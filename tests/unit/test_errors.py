"""Error translation at the MCP boundary.

The properties under test are (a) a stable machine-readable code reaches the client,
(b) a message written for a model to act on reaches the client, and (c) nothing about the
server's internals or credentials does.

asyncpg's exception classes are constructible from Python, so all of this runs without a
database.
"""

from __future__ import annotations

import asyncio
import json

import asyncpg
import pytest
from asyncpg.exceptions._base import DataError as ClientDataError
from mcp.server.mcpserver.exceptions import ToolError

from app.exceptions import (
    QueryTimeoutError,
    ReadOnlyViolationError,
    SqlPolicyError,
)
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.observability.redact import REDACTED, Redactor

pytestmark = pytest.mark.unit

DSN = "postgresql://mcp:sup3rs3cret@db.internal:5432/appdb"
SECRET = "bearer-secret-value-0123456789abcdef"


@pytest.fixture
def translator() -> ErrorTranslator:
    return ErrorTranslator(Redactor((DSN, SECRET, "sup3rs3cret")))


def payload_of(error: ToolError) -> dict[str, object]:
    return json.loads(str(error))


# --- codes -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("exception", "expected_code"),
    [
        (asyncpg.UndefinedTableError("no table"), "undefined_table"),
        (asyncpg.UndefinedColumnError("no column"), "undefined_column"),
        (asyncpg.UndefinedFunctionError("no function"), "undefined_function"),
        (asyncpg.InsufficientPrivilegeError("denied"), "permission_denied"),
        (asyncpg.ReadOnlySQLTransactionError("read only"), "read_only_violation"),
        (asyncpg.UniqueViolationError("dup"), "constraint_violation"),
        (asyncpg.ForeignKeyViolationError("fk"), "constraint_violation"),
        (asyncpg.NotNullViolationError("null"), "constraint_violation"),
        (asyncpg.CheckViolationError("check"), "constraint_violation"),
        (asyncpg.QueryCanceledError("cancelled"), "query_timeout"),
        (asyncpg.DeadlockDetectedError("deadlock"), "deadlock"),
        (asyncpg.LockNotAvailableError("lock"), "lock_timeout"),
        (asyncpg.TooManyConnectionsError("full"), "connection_failure"),
        (asyncpg.ConfigurationLimitExceededError("temp_file_limit"), "limit_exceeded"),
        (asyncpg.InvalidTextRepresentationError("bad value"), "invalid_value"),
        (asyncpg.DivisionByZeroError("div0"), "invalid_value"),
    ],
)
def test_asyncpg_exceptions_map_to_stable_codes(
    translator: ErrorTranslator, exception: BaseException, expected_code: str
) -> None:
    """Agents branch on these codes, so they are part of the tool contract."""
    error = translator.to_tool_error(exception, tool="execute_sql")
    assert payload_of(error)["error"] == expected_code


def test_domain_exceptions_keep_their_own_code_and_message(translator: ErrorTranslator) -> None:
    error = translator.to_tool_error(
        SqlPolicyError("DROP is not permitted here."), tool="execute_sql"
    )
    body = payload_of(error)
    assert body["error"] == "dangerous_statement"
    assert body["message"] == "DROP is not permitted here."


def test_timeouts_map_to_query_timeout(translator: ErrorTranslator) -> None:
    """`asyncio.TimeoutError` is an alias of the builtin `TimeoutError` since Python 3.11,
    so one branch covers both an asyncio timeout and `asyncio.timeout()` expiring."""
    assert asyncio.TimeoutError is TimeoutError
    body = payload_of(translator.to_tool_error(TimeoutError(), tool="execute_sql"))
    assert body["error"] == QueryTimeoutError.code


def test_unknown_exceptions_become_an_opaque_internal_error(
    translator: ErrorTranslator,
) -> None:
    """An unanticipated exception has not been reviewed for what it might leak, so the
    client gets nothing but a generic message and the traceback stays server-side."""
    error = translator.to_tool_error(
        RuntimeError("internal detail: /app/secrets/key.pem"), tool="execute_sql"
    )
    body = payload_of(error)
    assert body["error"] == "internal_error"
    assert "key.pem" not in str(error)
    assert "RuntimeError" not in str(error)


def test_unmapped_postgres_error_reports_its_sqlstate(translator: ErrorTranslator) -> None:
    """A SQLSTATE is useful even when we have no specific mapping for the error."""
    error = translator.to_tool_error(asyncpg.PostgresError("odd"), tool="execute_sql")
    assert payload_of(error)["error"] == "database_error"


# --- retryable -------------------------------------------------------------------------

REPORTED_BIND_ERROR = (
    'bind message supplies 0 parameters, but prepared statement "" requires 1'
)


def test_a_protocol_violation_is_not_reported_as_a_lost_connection(
    translator: ErrorTranslator,
) -> None:
    """The production report: SQLSTATE 08P01 reached the agent as "The database connection
    was lost. Retrying may succeed.", so it rewrote perfectly valid SQL."""
    body = payload_of(
        translator.to_tool_error(
            asyncpg.ProtocolViolationError(REPORTED_BIND_ERROR), tool="execute_sql"
        )
    )
    assert body["error"] == "protocol_error"
    assert body["retryable"] is False
    assert "not in your SQL" in str(body["message"])
    assert "lost" not in str(body["message"])


@pytest.mark.parametrize(
    ("exception", "expected_code", "retryable"),
    [
        # Transient: the identical call can succeed with nothing changed.
        (asyncpg.ConnectionDoesNotExistError("gone"), "connection_failure", True),
        (asyncpg.ConnectionFailureError("reset"), "connection_failure", True),
        (asyncpg.TooManyConnectionsError("full"), "connection_failure", True),
        (asyncpg.InterfaceError("connection is closed"), "connection_failure", True),
        (ConnectionResetError(), "connection_failure", True),
        (asyncpg.DeadlockDetectedError("deadlock"), "deadlock", True),
        (asyncpg.SerializationError("could not serialize"), "serialization_failure", True),
        (asyncpg.LockNotAvailableError("lock"), "lock_timeout", True),
        # Deterministic: repeating the call fails the same way.
        (asyncpg.ProtocolViolationError(REPORTED_BIND_ERROR), "protocol_error", False),
        (ClientDataError("invalid input for query argument $1"), "invalid_value", False),
        (asyncpg.InvalidDatetimeFormatError("bad date"), "invalid_value", False),
        (asyncpg.QueryCanceledError("statement timeout"), "query_timeout", False),
        (TimeoutError(), "query_timeout", False),
        (asyncpg.UndefinedTableError("no table"), "undefined_table", False),
        (asyncpg.InsufficientPrivilegeError("denied"), "permission_denied", False),
        (asyncpg.PostgresError("odd"), "database_error", False),
        (SqlPolicyError("refused"), "dangerous_statement", False),
        (ReadOnlyViolationError("read-only"), "read_only_violation", False),
        (RuntimeError("bug"), "internal_error", False),
    ],
)
def test_every_error_says_whether_retrying_can_help(
    translator: ErrorTranslator, exception: BaseException, expected_code: str, retryable: bool
) -> None:
    body = payload_of(translator.to_tool_error(exception, tool="execute_sql"))
    assert body["error"] == expected_code
    assert body["retryable"] is retryable


def test_a_refused_write_tool_on_a_read_only_connection_is_structured() -> None:
    """The one refusal produced outside the error boundary still carries a code and
    ``retryable``, so agents can branch on it like every other error."""
    from app.context import Principal, current_principal
    from app.mcpsrv.server import DynamicMCPServer

    server = DynamicMCPServer(name="t")
    token = current_principal.set(Principal(kind="developer_token", read_only=True))
    try:
        result = asyncio.run(server.call_tool("insert_rows", {}))
    finally:
        current_principal.reset(token)

    body = json.loads(result.content[0].text)
    assert result.is_error is True
    assert body["error"] == "read_only_violation"
    assert body["retryable"] is False


# --- no leakage ------------------------------------------------------------------------


def test_credentials_in_a_database_message_are_redacted(translator: ErrorTranslator) -> None:
    """asyncpg error text can embed the DSN, and a ToolError message travels to the
    client — where the *log* redactor would never see it."""
    error = translator.to_tool_error(
        asyncpg.InterfaceError(f"could not connect to {DSN}"), tool="execute_sql"
    )
    text = str(error)
    assert "sup3rs3cret" not in text
    assert DSN not in text


def test_bearer_secret_is_redacted_from_error_text(translator: ErrorTranslator) -> None:
    error = translator.to_tool_error(
        ReadOnlyViolationError(f"token {SECRET} was used"), tool="execute_sql"
    )
    assert SECRET not in str(error)
    assert REDACTED in str(error)


def test_useful_database_detail_is_preserved(translator: ErrorTranslator) -> None:
    """The database's own message names the actual problem — a misspelled column, the
    violated constraint — which is exactly what an agent needs to fix its next attempt."""
    exception = asyncpg.UndefinedColumnError('column "totl" does not exist')
    body = payload_of(translator.to_tool_error(exception, tool="execute_sql"))
    assert "totl" in str(body.get("detail", ""))


def test_detail_is_capped_in_length(translator: ErrorTranslator) -> None:
    """A constraint violation can quote an enormous row."""
    exception = asyncpg.CheckViolationError("x" * 10_000)
    body = payload_of(translator.to_tool_error(exception, tool="insert_rows"))
    assert len(str(body.get("detail", ""))) <= 620


# --- the boundary itself ---------------------------------------------------------------


async def test_boundary_converts_an_exception_to_a_tool_error(
    translator: ErrorTranslator,
) -> None:
    with pytest.raises(ToolError) as excinfo:
        async with error_boundary(translator, "execute_sql"):
            raise asyncpg.UndefinedTableError("nope")
    assert payload_of(excinfo.value)["error"] == "undefined_table"


async def test_boundary_passes_a_successful_result_through(
    translator: ErrorTranslator,
) -> None:
    async def run() -> str:
        async with error_boundary(translator, "execute_sql"):
            return "value"

    assert await run() == "value"


async def test_boundary_does_not_rewrap_a_tool_error(translator: ErrorTranslator) -> None:
    """A ToolError is already the right shape, from a nested call or a deliberate raise."""
    original = ToolError("already shaped")
    with pytest.raises(ToolError) as excinfo:
        async with error_boundary(translator, "execute_sql"):
            raise original
    assert excinfo.value is original


async def test_boundary_lets_cancellation_propagate(translator: ErrorTranslator) -> None:
    """Swallowing CancelledError would break request cancellation and hang shutdown."""
    with pytest.raises(asyncio.CancelledError):
        async with error_boundary(translator, "execute_sql"):
            raise asyncio.CancelledError
