"""The allow/deny decision for submitted SQL (L2).

Pure: takes a :class:`SqlPolicy` value object and a SQL string, returns nothing or
raises. No database, no MCP SDK, no settings import — which is what lets the security
corpus in ``tests/security`` cover every rule with no fixtures.

The posture is **allow-list, fail closed**. We enumerate what is permitted and refuse
everything else, including statements sqlglot could not classify. A deny-list is only as
good as the enumeration behind it, and the enumeration is always incomplete; an
allow-list is wrong in the safe direction.

This layer is one of four. The others are the ``READ_ONLY`` flag, PostgreSQL's own
``default_transaction_read_only`` (asserted per transaction, see ``app/db/pool.py``),
and a least-privilege database role. Any one of them failing should not open a hole.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.exceptions import (
    InvalidSqlError,
    QueryTooLongError,
    ReadOnlyViolationError,
    SchemaNotAllowedError,
    SqlPolicyError,
)
from app.sql.parse import ParsedStatement, SqlParseFailure, StatementKind, parse_single

# The only statement kinds that may ever reach PostgreSQL through execute_sql.
_READ_KINDS = frozenset({StatementKind.SELECT})

# Kinds permitted once writes are enabled.
_DML_KINDS = frozenset(
    {StatementKind.INSERT, StatementKind.UPDATE, StatementKind.DELETE, StatementKind.MERGE}
)

# Kinds permitted only with the ADMIN capability, and never by default.
_DDL_KINDS = frozenset({StatementKind.CREATE, StatementKind.ALTER, StatementKind.DROP})

# Refused in every mode, regardless of flags, because there is no configuration in which
# an AI agent needs them and each one is either catastrophic or a sandbox escape.
_ALWAYS_REFUSED: dict[StatementKind, str] = {
    StatementKind.TRUNCATE: "TRUNCATE removes every row and cannot be rolled back per-row",
    StatementKind.GRANT: "GRANT changes database permissions",
    StatementKind.REVOKE: "REVOKE changes database permissions",
    StatementKind.COPY: (
        "COPY can read or write server-side files, and COPY ... PROGRAM runs shell commands"
    ),
    StatementKind.KILL: "terminating backends is not permitted",
    StatementKind.ATTACH: "attaching databases is not permitted",
    StatementKind.LOCK: "explicit LOCK can block other sessions indefinitely",
    StatementKind.CALL: "CALL runs a stored procedure whose body cannot be analysed",
    # SET/RESET/DISCARD are refused specifically because they can switch off the
    # session-level read-only guard this server relies on.
    StatementKind.SET: (
        "changing session settings is not permitted; it could disable the server's "
        "read-only guard"
    ),
}

# Functions that work fine inside a PostgreSQL read-only transaction but have effects
# outside the transaction's data — the exact gap that `default_transaction_read_only`
# does not close. PostgreSQL's notion of read-only covers table writes, not side effects.
_REFUSED_FUNCTIONS: dict[str, str] = {
    "pg_terminate_backend": "terminates other database sessions",
    "pg_cancel_backend": "cancels other database sessions",
    "pg_reload_conf": "reloads server configuration",
    "pg_rotate_logfile": "manipulates server log files",
    "pg_read_file": "reads files from the database server's filesystem",
    "pg_read_binary_file": "reads files from the database server's filesystem",
    "pg_ls_dir": "lists directories on the database server",
    "pg_stat_file": "inspects the database server's filesystem",
    "lo_import": "reads a server-side file into a large object",
    "lo_export": "writes a large object to a server-side file",
    "lo_unlink": "deletes a large object",
    "setval": "mutates a sequence, which a read-only transaction does not prevent",
    "nextval": "advances a sequence, which a read-only transaction does not prevent",
    "pg_create_restore_point": "writes to the write-ahead log",
    "pg_switch_wal": "writes to the write-ahead log",
    "pg_drop_replication_slot": "removes a replication slot",
    "pg_promote": "promotes a standby server",
    "dblink": "opens an outbound connection, bypassing this server's controls",
    "dblink_exec": "executes arbitrary SQL on another server",
    "dblink_connect": "opens an outbound connection, bypassing this server's controls",
    "query_to_xml": "can execute arbitrary SQL passed as a string",
    "pg_sleep": "holds a connection open without doing work",
    "pg_sleep_for": "holds a connection open without doing work",
    "pg_sleep_until": "holds a connection open without doing work",
}

# Schemas an agent has no business reading, even when ALLOWED_SCHEMAS is unset.
SYSTEM_SCHEMAS = frozenset({"pg_catalog", "information_schema", "pg_toast"})


@dataclass(frozen=True)
class SqlPolicy:
    """A snapshot of the rules in force.

    A frozen value object rather than a reference to ``Settings`` so the policy can be
    constructed directly in tests without building a full configuration, and so no tool
    can mutate the rules at runtime.
    """

    read_only: bool = True
    allow_dml: bool = False
    allow_ddl: bool = False
    max_query_length: int = 50_000
    allowed_schemas: tuple[str, ...] = ()
    allow_system_schemas: bool = False
    """Set only for this server's own catalog introspection, never for user SQL."""
    platform_managed: bool = False
    """The rules come from a Brandlocus connection, not this server's environment.

    Changes only what refusals tell the caller to do: a developer behind a platform
    token cannot set ALLOW_DDL, so naming it would send them after the wrong fix.
    """

    @classmethod
    def from_settings(cls, settings: object) -> SqlPolicy:
        """Build from a ``Settings`` instance without importing it (keeps this pure)."""
        return cls(
            read_only=bool(getattr(settings, "read_only", True)),
            allow_dml=not bool(getattr(settings, "read_only", True)),
            allow_ddl=bool(getattr(settings, "allow_ddl", False))
            and bool(getattr(settings, "enable_dangerous_tools", False)),
            max_query_length=int(getattr(settings, "max_query_length", 50_000)),
            allowed_schemas=tuple(getattr(settings, "allowed_schema_list", ()) or ()),
        )


def validate_read_query(sql: str, policy: SqlPolicy) -> ParsedStatement:
    """Validate SQL that must not write, whatever the server's mode.

    Used by the query-analysis and counting paths, where a write would be nonsensical
    even on a writable server.
    """
    statement = _parse(sql, policy)
    if statement.writes or statement.kind not in _READ_KINDS:
        raise SqlPolicyError(
            f"this tool accepts read-only SELECT statements; got {_name(statement)}. "
            "Use execute_sql for statements that modify data."
        )
    _check_functions(statement)
    _check_schemas(statement, policy)
    return statement


def validate_statement(sql: str, policy: SqlPolicy) -> ParsedStatement:
    """Validate arbitrary submitted SQL against the full policy.

    Raises a :class:`~app.exceptions.PostgresMCPError` subclass whose ``code`` is stable
    and whose message tells the model what to do instead.
    """
    statement = _parse(sql, policy)

    # Order matters: report the most specific, most actionable reason first.
    refusal = _ALWAYS_REFUSED.get(statement.kind)
    if refusal is not None:
        raise SqlPolicyError(
            f"{_name(statement)} is never permitted by this server: {refusal}."
        )

    if statement.kind is StatementKind.UNKNOWN:
        raise _unknown_statement_error(statement)

    if statement.locking:
        raise SqlPolicyError(
            "SELECT ... FOR UPDATE/SHARE takes row locks and is not permitted. "
            "Remove the locking clause."
        )

    # `writes` is the authoritative signal, not `kind`. A data-modifying CTE and a
    # SELECT ... INTO both present a SELECT root while writing underneath.
    if statement.writes:
        _check_write_allowed(statement, policy)
    elif statement.kind not in _READ_KINDS:
        # Parsed, not a write, but not something we chose to allow either.
        raise SqlPolicyError(
            f"{_name(statement)} is not supported by this server. "
            "Supported statements are SELECT queries"
            + (", INSERT, UPDATE and DELETE" if policy.allow_dml else "")
            + "."
        )

    _check_functions(statement)
    _check_schemas(statement, policy)
    return statement


def _parse(sql: str, policy: SqlPolicy) -> ParsedStatement:
    if not sql or not sql.strip():
        raise InvalidSqlError("no SQL was provided")

    # Length is checked before parsing: rejecting a 50 MB string should not require
    # building an AST for it.
    if len(sql) > policy.max_query_length:
        raise QueryTooLongError(
            f"SQL is {len(sql)} characters, which exceeds the configured maximum of "
            f"{policy.max_query_length}. Split the work into smaller statements."
        )

    try:
        return parse_single(sql)
    except SqlParseFailure as exc:
        # Fail closed. sqlglot does not model every PostgreSQL form, so "we could not
        # understand this" must mean "refused", never "pass it through and hope".
        raise InvalidSqlError(
            f"{exc.message} This server refuses SQL it cannot fully analyse."
        ) from None


def _check_write_allowed(statement: ParsedStatement, policy: SqlPolicy) -> None:
    if policy.read_only:
        if policy.platform_managed:
            raise ReadOnlyViolationError(
                f"this database connection is read-only and {_name(statement)} would "
                "modify the database. An administrator can switch the connection to "
                "Read & Write in the Brandlocus dashboard. " + _write_detail(statement)
            )
        raise ReadOnlyViolationError(
            f"the server is in read-only mode and {_name(statement)} would modify the "
            "database. " + _write_detail(statement)
        )

    if statement.selects_into:
        # Named separately from other DDL because "SELECT ... INTO is DDL" is genuinely
        # surprising, and a message reading "SELECT changes the database schema" looks
        # like a bug in this server rather than an explanation.
        raise SqlPolicyError(
            "SELECT ... INTO creates a new table, so it counts as DDL and requires both "
            "ALLOW_DDL and ENABLE_DANGEROUS_TOOLS. To read the rows without creating a "
            "table, drop the INTO clause."
        )

    if statement.kind in _DDL_KINDS:
        if not policy.allow_ddl:
            if policy.platform_managed:
                raise SqlPolicyError(
                    f"{_name(statement)} changes the database schema, which is not "
                    "enabled for this database connection. An administrator can turn on "
                    "'Allow schema changes (DDL)' for it in the Brandlocus dashboard."
                )
            raise SqlPolicyError(
                f"{_name(statement)} changes the database schema, which requires both "
                "ALLOW_DDL and ENABLE_DANGEROUS_TOOLS to be enabled."
            )
        return

    if statement.kind in _DML_KINDS:
        if not policy.allow_dml:
            raise ReadOnlyViolationError(
                f"{_name(statement)} modifies data, which is not enabled on this server."
            )
        return

    if statement.kind is StatementKind.SELECT:
        # A SELECT root that writes underneath: a data-modifying CTE. Refused even on a
        # writable server, because the write is hidden from the statement's apparent kind
        # and therefore from every audit and log line that records it.
        raise SqlPolicyError(
            "this statement looks like a SELECT but contains a data-modifying CTE (a "
            "WITH clause performing INSERT, UPDATE or DELETE). That is refused because "
            "the write is not visible in the statement's shape. Issue the INSERT, UPDATE "
            "or DELETE directly, or use the insert_rows / update_rows / delete_rows tools."
        )

    # A write reached us whose kind we did not classify as DML or DDL. Refuse rather
    # than guess which bucket it belongs in.
    raise SqlPolicyError(
        f"{_name(statement)} modifies the database in a way this server does not allow."
    )


def _check_functions(statement: ParsedStatement) -> None:
    for name in statement.functions:
        reason = _REFUSED_FUNCTIONS.get(name)
        if reason is not None:
            raise SqlPolicyError(
                f"the function {name}() is not permitted: it {reason}. "
                "PostgreSQL's read-only mode does not block it, so this server does."
            )


def _check_schemas(statement: ParsedStatement, policy: SqlPolicy) -> None:
    """Enforce ``ALLOWED_SCHEMAS`` against explicitly qualified table references.

    Best-effort by nature and documented as such: an unqualified name resolves through
    ``search_path`` at execution time, and set-returning functions can produce rows we
    cannot attribute to a schema. A least-privilege database role is the authoritative
    control; this catches the common case early and with a clear message.
    """
    for table in statement.tables:
        if table.schema is None:
            continue
        schema = table.schema.lower()

        if schema in SYSTEM_SCHEMAS and not policy.allow_system_schemas:
            raise SchemaNotAllowedError(
                f"the {table.schema} schema is not readable through this tool. "
                "Use the dedicated introspection tools (list_tables, describe_table, "
                "list_indexes, ...) instead of querying system catalogs directly."
            )

        if policy.allowed_schemas and schema not in {s.lower() for s in policy.allowed_schemas}:
            raise SchemaNotAllowedError(
                f"schema {table.schema!r} is not in the allowed list "
                f"({', '.join(policy.allowed_schemas)}). Query one of those instead."
            )


def _unknown_statement_error(statement: ParsedStatement) -> SqlPolicyError:
    hint = statement.command_hint
    # These arrive as unclassifiable commands but have a specific, better answer than
    # "unsupported", so point at the tool that does the job properly.
    targeted = {
        "EXPLAIN": (
            "EXPLAIN cannot be submitted as raw SQL. Use the explain_query tool, which "
            "builds the EXPLAIN itself so the analyze option stays under server control."
        ),
        "SHOW": (
            "SHOW is not supported. Read a setting with "
            "SELECT current_setting('name') instead."
        ),
        "REFRESH MATERIALIZED VIEW": (
            "REFRESH MATERIALIZED VIEW rewrites the view's contents and is not permitted."
        ),
        "DO": (
            "DO executes an anonymous code block, which cannot be analysed, "
            "and is not permitted."
        ),
        "VACUUM": "VACUUM is a maintenance operation and is not permitted.",
        "REINDEX": "REINDEX is a maintenance operation and is not permitted.",
        "CLUSTER": "CLUSTER rewrites a table and is not permitted.",
        "ANALYZE": "ANALYZE updates planner statistics and is not permitted.",
        "DISCARD": "DISCARD resets session state, including this server's read-only guard.",
        "RESET": "RESET resets session state, including this server's read-only guard.",
        "PREPARE": "PREPARE/EXECUTE can run SQL this server never analysed and is not permitted.",
        "EXECUTE": "PREPARE/EXECUTE can run SQL this server never analysed and is not permitted.",
        "LISTEN": "LISTEN/NOTIFY require session state this server does not maintain.",
        "NOTIFY": "LISTEN/NOTIFY require session state this server does not maintain.",
        "CHECKPOINT": "CHECKPOINT is a server-level operation and is not permitted.",
        "COMMENT": "COMMENT modifies object metadata and is not permitted.",
    }
    if hint and hint in targeted:
        return SqlPolicyError(targeted[hint])
    if hint:
        return SqlPolicyError(
            f"{hint} is not a statement this server supports. Only SELECT queries "
            "(and, when enabled, INSERT/UPDATE/DELETE) are accepted."
        )
    return SqlPolicyError(
        "this statement is not one the server can analyse, so it is refused. "
        "Only SELECT queries (and, when enabled, INSERT/UPDATE/DELETE) are accepted."
    )


def _write_detail(statement: ParsedStatement) -> str:
    """Explain *why* something that looks like a read is classified as a write.

    Without this, refusing ``WITH x AS (INSERT ...) SELECT * FROM x`` looks like a bug to
    an agent that believes it submitted a SELECT.
    """
    if statement.selects_into:
        return "SELECT ... INTO creates a new table."
    if statement.kind is StatementKind.SELECT:
        return (
            "Although the statement begins with SELECT, it contains a data-modifying "
            "sub-statement (for example a CTE that performs an INSERT)."
        )
    return ""


def _name(statement: ParsedStatement) -> str:
    if statement.kind is StatementKind.UNKNOWN:
        return statement.command_hint or "this statement"
    return statement.kind.value.upper()
