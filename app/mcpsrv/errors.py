"""The error boundary between the database and MCP clients (L6).

This is the **only** module that knows how to turn an internal failure into something a
client sees. Keeping it here rather than inside ``app/db`` or ``app/sql`` means those
layers never import the MCP SDK, which is what makes their tests fast and their reuse
possible.

The contract, from the SDK's own semantics:

* raising ``ToolError`` returns ``is_error=True`` with **our** message to the model, and
  logs at INFO with no traceback;
* raising anything else returns only ``Error executing tool <name>`` to the client, and
  logs the traceback at ERROR.

So §20 ("never expose raw Python stack traces") is satisfied by construction: every
failure we anticipated becomes a ``ToolError`` with an actionable message, and every
failure we did not becomes an opaque message to the client plus a full traceback in our
logs. The one thing we must not do is let a raw asyncpg message through, because those
can contain the DSN.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

import asyncpg

# asyncpg's *client-side* encode error ("invalid input for query argument $1"). Its public
# name, asyncpg.DataError, belongs to the unrelated server-side SQLSTATE class 22, so the
# client one is only reachable from the module that defines it.
from asyncpg.exceptions._base import DataError as ClientDataError
from mcp.server.mcpserver.exceptions import ToolError

from app.config.logging import get_logger
from app.exceptions import (
    DatabaseUnavailableError,
    PoolSaturatedError,
    PostgresMCPError,
    QueryTimeoutError,
    StatementFailed,
)
from app.observability.redact import Redactor

log = get_logger(__name__)

# asyncpg exception -> (stable code, message for the model). The message is written for
# an agent that has to decide what to do next, so each one says how to proceed.
_ASYNCPG_MAP: list[tuple[type[BaseException], str, str]] = [
    (
        asyncpg.UndefinedTableError,
        "undefined_table",
        "That table or view does not exist. Use list_tables to see what is available; "
        "remember names are case-sensitive when quoted.",
    ),
    (
        asyncpg.UndefinedColumnError,
        "undefined_column",
        "That column does not exist. Use describe_table to see the available columns.",
    ),
    (
        asyncpg.UndefinedFunctionError,
        "undefined_function",
        "No function matches that name and argument types. Check the argument types, or "
        "use list_functions to see what is defined.",
    ),
    (
        asyncpg.UndefinedObjectError,
        "undefined_object",
        "That database object does not exist.",
    ),
    (
        asyncpg.InsufficientPrivilegeError,
        "permission_denied",
        "The database role used by this server is not permitted to do that. This is a "
        "deliberate restriction; it cannot be worked around from here.",
    ),
    (
        asyncpg.ReadOnlySQLTransactionError,
        "read_only_violation",
        "The database refused the write because this server runs its queries in "
        "read-only transactions.",
    ),
    (
        asyncpg.UniqueViolationError,
        "constraint_violation",
        "A unique constraint was violated: a row with that key already exists.",
    ),
    (
        asyncpg.ForeignKeyViolationError,
        "constraint_violation",
        "A foreign key constraint was violated: the referenced row does not exist, or "
        "other rows still reference this one.",
    ),
    (
        asyncpg.NotNullViolationError,
        "constraint_violation",
        "A NOT NULL constraint was violated: a required column was missing or null.",
    ),
    (
        asyncpg.CheckViolationError,
        "constraint_violation",
        "A CHECK constraint was violated. Use describe_table to see the constraint "
        "definitions.",
    ),
    (
        asyncpg.ExclusionViolationError,
        "constraint_violation",
        "An exclusion constraint was violated.",
    ),
    (
        asyncpg.IntegrityConstraintViolationError,
        "constraint_violation",
        "A database constraint was violated.",
    ),
    (
        asyncpg.QueryCanceledError,
        "query_timeout",
        "The query exceeded the server's statement timeout and was cancelled. Add a more "
        "selective WHERE clause, reduce the row count, or aggregate in SQL instead of "
        "returning raw rows.",
    ),
    (
        asyncpg.InvalidTextRepresentationError,
        "invalid_value",
        "A value could not be converted to the column's type. Check the value formats "
        "against the column types from describe_table.",
    ),
    (
        asyncpg.DatatypeMismatchError,
        "invalid_value",
        "A value's type does not match the column's type.",
    ),
    (
        asyncpg.NumericValueOutOfRangeError,
        "invalid_value",
        "A numeric value is out of range for its column type.",
    ),
    (
        asyncpg.DivisionByZeroError,
        "invalid_value",
        "The query divided by zero. Guard the divisor, for example with NULLIF.",
    ),
    (
        # The rest of SQLSTATE class 22 (data exception): bad datetime formats, invalid
        # regular expressions, and so on. Always a property of the values in the query.
        asyncpg.DataError,
        "invalid_value",
        "A value in the query was invalid for the operation applied to it.",
    ),
    (
        asyncpg.SyntaxOrAccessError,
        "invalid_sql",
        "PostgreSQL rejected the statement as invalid.",
    ),
    (
        asyncpg.DeadlockDetectedError,
        "deadlock",
        "A deadlock was detected and this transaction was rolled back. Retrying is "
        "usually safe.",
    ),
    (
        asyncpg.TransactionRollbackError,
        "serialization_failure",
        "PostgreSQL rolled the transaction back because it conflicted with a concurrent "
        "one. Nothing was changed; the same call can be retried as is.",
    ),
    (
        asyncpg.LockNotAvailableError,
        "lock_timeout",
        "A required lock could not be acquired within the lock timeout; another session "
        "holds it.",
    ),
    (
        asyncpg.TooManyConnectionsError,
        "connection_failure",
        "The database has no connection slots available.",
    ),
    (
        asyncpg.ProgramLimitExceededError,
        "limit_exceeded",
        "A PostgreSQL internal limit was exceeded, for example too many columns or an "
        "over-long identifier.",
    ),
    (
        asyncpg.ConfigurationLimitExceededError,
        "limit_exceeded",
        "A configured database limit was exceeded, such as temp_file_limit. The query "
        "needs to process less data.",
    ),
    # Before PostgresConnectionError, which it subclasses: SQLSTATE 08P01 is a
    # wire-protocol disagreement, not a lost connection. It used to be reported as
    # "connection lost, retrying may succeed", which sent agents off rewriting valid SQL.
    (
        asyncpg.ProtocolViolationError,
        "protocol_error",
        "The database rejected the request at the wire-protocol level. This is a fault "
        "in this server or a connection pooler between it and the database, not in your "
        "SQL: do not rewrite the query. If it persists, report it to an administrator.",
    ),
    (
        asyncpg.PostgresConnectionError,
        "connection_failure",
        "The database connection was lost. Retrying may succeed.",
    ),
]

# Client-side asyncpg failures. Checked separately because asyncpg's InterfaceError is
# not a PostgresError, and its subclasses mean different things: a value that cannot be
# encoded for its parameter is the caller's to fix, a closed connection is transient.
_INTERFACE_MAP: list[tuple[type[BaseException], str, str]] = [
    (
        ClientDataError,
        "invalid_value",
        "A value could not be sent as the parameter type PostgreSQL expects. Check the "
        "value formats against the column types from describe_table.",
    ),
    (
        asyncpg.InterfaceError,
        "connection_failure",
        "The database connection failed while running the query. Retrying may succeed.",
    ),
]

# Codes for which repeating the identical call can succeed with nothing changed. Every
# other code is deterministic: the same call fails the same way until something about
# the request (or the server's configuration) changes. One table rather than a flag per
# call site, so a new code is non-retryable until someone decides otherwise.
RETRYABLE_CODES: frozenset[str] = frozenset(
    {
        "connection_failure",
        "pool_saturated",
        "deadlock",
        "serialization_failure",
        "lock_timeout",
    }
)


def is_retryable(code: str) -> bool:
    return code in RETRYABLE_CODES


class ErrorTranslator:
    """Turns internal failures into ``ToolError``s, redacting as it goes.

    Holds a :class:`Redactor` because a database error message can embed the DSN, and a
    ``ToolError`` message travels to the client — where the log redactor would never see
    it.
    """

    def __init__(self, redactor: Redactor, *, include_detail: bool = True) -> None:
        self._redactor = redactor
        self._include_detail = include_detail

    def to_tool_error(self, exc: BaseException, *, tool: str) -> ToolError:
        failed_statement: int | None = None
        if isinstance(exc, StatementFailed):
            failed_statement, exc = exc.index, exc.original
        code, message, detail = self.classify(exc)
        payload = error_payload(code, message)
        if failed_statement is not None:
            # Which statement of a multi-statement call failed; the whole call was rolled
            # back, so nothing before it took effect either.
            payload["failed_statement"] = failed_statement
            payload["rolled_back"] = True
        if detail and self._include_detail:
            payload["detail"] = detail

        log_fn = log.warning if code != "internal_error" else log.error
        log_fn(
            "tool_failed",
            mcp_tool=tool,
            error_code=code,
            exception=type(exc).__name__,
            sqlstate=getattr(exc, "sqlstate", None),
        )
        # JSON rather than prose so an agent can branch on `error` reliably instead of
        # pattern-matching an English sentence.
        return ToolError(json.dumps(payload))

    def classify(self, exc: BaseException) -> tuple[str, str, str | None]:
        """Map an exception to ``(code, message, detail)``."""
        # Our own exceptions already carry a code and a message written for a model.
        if isinstance(exc, PostgresMCPError):
            return exc.code, self._redactor.scrub_text(exc.message), None

        if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
            return (
                QueryTimeoutError.code,
                "The operation timed out. Reduce the amount of data involved, or raise "
                "QUERY_TIMEOUT_SECONDS if this query is legitimately slow.",
                None,
            )

        if isinstance(exc, asyncpg.PostgresError):
            return self._classify_postgres(exc)

        for exc_type, code, message in _INTERFACE_MAP:
            if isinstance(exc, exc_type):
                return code, message, None

        if isinstance(exc, ConnectionError | OSError):
            return (
                DatabaseUnavailableError.code,
                "The database could not be reached.",
                None,
            )

        # Unanticipated. The generic message is intentional: whatever this is, we have
        # not reviewed it for leaking internals, so the traceback stays server-side.
        return (
            "internal_error",
            "The server hit an unexpected internal error. The details were logged; "
            "nothing about the failure is available here.",
            None,
        )

    def _classify_postgres(self, exc: asyncpg.PostgresError) -> tuple[str, str, str | None]:
        for exc_type, code, message in _ASYNCPG_MAP:
            if isinstance(exc, exc_type):
                return code, message, self._postgres_detail(exc)

        sqlstate = getattr(exc, "sqlstate", None)
        return (
            "database_error",
            "PostgreSQL rejected the operation"
            + (f" (SQLSTATE {sqlstate})" if sqlstate else "")
            + ".",
            self._postgres_detail(exc),
        )

    def _postgres_detail(self, exc: asyncpg.PostgresError) -> str | None:
        """The database's own message, redacted and trimmed.

        Genuinely useful to an agent — "column orders.totl does not exist" names the
        typo — but it goes through the redactor first because asyncpg messages can carry
        connection details, and it is capped so a constraint error quoting a huge row
        cannot flood the response.
        """
        parts: list[str] = []
        message = str(getattr(exc, "message", "") or exc)
        if message:
            parts.append(message)
        for attr in ("detail", "hint", "constraint_name"):
            value = getattr(exc, attr, None)
            if value:
                parts.append(f"{attr}: {value}")
        if not parts:
            return None
        return self._redactor.scrub_text(" | ".join(parts))[:600]


def error_payload(code: str, message: str) -> dict[str, Any]:
    """The JSON body of every error a client sees, so all of them carry ``retryable``."""
    return {"error": code, "message": message, "retryable": is_retryable(code)}


@asynccontextmanager
async def error_boundary(
    translator: ErrorTranslator, tool_name: str
) -> AsyncGenerator[None]:
    """Translate any failure inside the block into a clean ``ToolError``.

    Used as ``async with error_boundary(...): return await impl(...)`` in every tool
    adapter, so no tool body needs its own try/except and none can leak a raw database
    message.

    Deliberately a context manager rather than a decorator. A decorator would have to
    ``functools.wraps`` the tool function, and ``wraps`` cannot copy ``__globals__`` —
    so with ``from __future__ import annotations`` in effect, the SDK's signature
    inspection would try to resolve the tool's string annotations (``Context``,
    ``AppContext``, ``Field``) against *this* module's namespace and fail with
    ``InvalidSignature``. Wrapping the body instead leaves the registered function
    untouched, which is what the SDK inspects.
    """
    try:
        yield
    except ToolError:
        # Already the right shape: a nested tool call, or a deliberate raise.
        raise
    except asyncio.CancelledError:
        # Client disconnected, or shutdown began. Must propagate untouched, or
        # cancellation stops working and shutdown hangs.
        raise
    except BaseException as exc:
        raise translator.to_tool_error(exc, tool=tool_name) from exc


def acquire_timeout_error() -> PoolSaturatedError:
    return PoolSaturatedError(
        "This server is at its concurrency limit and no database connection was "
        "available. Retry shortly, or raise MAX_CONCURRENT_REQUESTS and "
        "DATABASE_POOL_MAX_SIZE together."
    )
