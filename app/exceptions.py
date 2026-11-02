"""Domain exceptions (L0).

This module deliberately imports nothing — not the MCP SDK, not asyncpg, not our own
config. Every layer below the MCP boundary raises these; a single decorator in
``app.mcpsrv.errors`` is the only place that knows how to turn them into MCP-visible
errors. That keeps the SQL and database layers testable without the SDK installed and
avoids a ``pool`` <-> ``errors`` import cycle.

``code`` is a stable, machine-readable string. It is part of the tool contract: agents
branch on it, and the security test suite asserts on it. Do not rename a code without
treating it as a breaking change.
"""

from __future__ import annotations


class PostgresMCPError(Exception):
    """Base class for every anticipated failure in this server.

    ``code`` reaches the MCP client; ``message`` is written for a model to read and act
    on, so it should say what to do differently, not just what went wrong.
    """

    code = "internal_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code


# --- configuration -------------------------------------------------------------------


class ConfigurationError(PostgresMCPError):
    """Invalid configuration found at startup. Always fatal — we fail fast on config."""

    code = "configuration_error"


# --- SQL policy / validation ---------------------------------------------------------


class SqlPolicyError(PostgresMCPError):
    """SQL was refused by the safety layer before it ever reached PostgreSQL."""

    code = "dangerous_statement"


class InvalidSqlError(PostgresMCPError):
    """SQL could not be parsed. We fail closed: unparseable means refused."""

    code = "invalid_sql"


class QueryTooLongError(PostgresMCPError):
    """SQL exceeded ``MAX_QUERY_LENGTH``."""

    code = "query_too_long"


class ReadOnlyViolationError(PostgresMCPError):
    """A write was attempted while the server is in read-only mode."""

    code = "read_only_violation"


class SchemaNotAllowedError(PostgresMCPError):
    """An object outside ``ALLOWED_SCHEMAS`` was referenced."""

    code = "schema_not_allowed"


class IdentifierError(PostgresMCPError):
    """A schema/table/column identifier was malformed or does not exist."""

    code = "invalid_identifier"


class InvalidArgumentError(PostgresMCPError):
    """A tool argument is outside what this connection allows (not an identifier)."""

    code = "invalid_argument"


class StatementFailed(Exception):
    """One statement of a multi-statement call failed; carries which one.

    Not a ``PostgresMCPError``: the error boundary classifies ``original`` exactly as it
    would on its own, then adds ``failed_statement`` so the agent knows where to look.
    """

    def __init__(self, index: int, original: BaseException) -> None:
        super().__init__(f"statement {index} failed")
        self.index = index
        self.original = original


# --- execution -----------------------------------------------------------------------


class QueryTimeoutError(PostgresMCPError):
    """The query exceeded the configured statement timeout."""

    code = "query_timeout"


class PoolSaturatedError(PostgresMCPError):
    """No connection was available within the acquire timeout.

    Deliberately distinct from :class:`QueryTimeoutError` so "the database is slow" is
    distinguishable from "this server is at capacity".
    """

    code = "pool_saturated"


class DatabaseUnavailableError(PostgresMCPError):
    """The database could not be reached at all."""

    code = "connection_failure"


class ReadOnlyAssertionFailedError(PostgresMCPError):
    """The read-only guard was not actually in effect on a connection.

    Raised when ``transaction_read_only`` is not ``on`` inside a read transaction, which
    happens when a connection pooler silently drops the ``default_transaction_read_only``
    startup parameter. This converts a silent loss of a security control into a loud,
    visible failure.
    """

    code = "read_only_assertion_failed"


class ResultTooLargeError(PostgresMCPError):
    """A single row or cell was too large to serialize within the output budget."""

    code = "result_too_large"


class FeatureDisabledError(PostgresMCPError):
    """The requested operation is disabled by configuration."""

    code = "feature_disabled"


class UnsupportedByServerError(PostgresMCPError):
    """The PostgreSQL server lacks a view or extension this tool needs.

    Managed Postgres frequently omits ``pg_stat_statements`` and friends; tools degrade
    with this rather than leaking a raw catalog error.
    """

    code = "unsupported_by_server"
