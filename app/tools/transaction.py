"""execute_transaction: several statements, all or nothing, with a dry run (L5).

Registered with the write tools, so a read-only connection never sees it. Every statement
passes the SQL guard under the caller's policy before any of them touches a connection:
the list is refused as a whole, naming the offending statement, rather than half-run.
"""

from __future__ import annotations

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from app.context import AppContext, ToolDeps
from app.db.execute import client_timeout_for
from app.db.pool import Database
from app.db.transaction import PlannedStatement, run_transaction
from app.exceptions import InvalidArgumentError, PostgresMCPError, StatementFailed
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.sql.policy import validate_statement
from app.tools._shared import db_of, require_writable

MAX_STATEMENTS = 50

TRANSACTION_TOOL = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
)


async def execute_transaction_impl(
    db: Database,
    deps: ToolDeps,
    *,
    statements: list[str],
    dry_run: bool = False,
    max_rows_per_statement: int = 5,
    statement_timeout_ms: int | None = None,
) -> dict[str, Any]:
    require_writable(deps)
    if not statements:
        raise InvalidArgumentError("no statements were given")
    if len(statements) > MAX_STATEMENTS:
        raise InvalidArgumentError(
            f"{len(statements)} statements exceeds the maximum of {MAX_STATEMENTS} per "
            "transaction. Split the work, or use delete_rows with batch_size for bulk "
            "deletes."
        )

    planned: list[PlannedStatement] = []
    for index, sql in enumerate(statements, start=1):
        try:
            planned.append(PlannedStatement(index, sql, validate_statement(sql, deps.policy)))
        except PostgresMCPError as exc:
            raise StatementFailed(index, exc) from exc

    timeout_ms = deps.write_timeout_ms(statement_timeout_ms)
    return await run_transaction(
        db,
        planned,
        dry_run=dry_run,
        rows_per_statement=max(1, min(max_rows_per_statement, deps.limits.max_rows)),
        limits=deps.limits,
        statement_timeout_ms=timeout_ms,
        client_timeout=client_timeout_for(timeout_ms, db.client_timeout),
        api_schemas=deps.api_exposed_schemas,
    )


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    @mcp.tool(
        name="execute_transaction",
        description=(
            "Run several SQL statements in one transaction: all commit or none do. "
            "dry_run=true executes them, reports per-statement row counts, triggers that "
            "fire and foreign-key cascades, then rolls back - commit the same list after. "
            "Each statement is checked like execute_sql."
        ),
        annotations=TRANSACTION_TOOL,
    )
    async def execute_transaction(
        ctx: Context[AppContext],
        statements: Annotated[
            list[str],
            Field(
                description="SQL statements, one per item, run in order.",
                min_length=1,
                max_length=MAX_STATEMENTS,
            ),
        ],
        dry_run: Annotated[
            bool,
            Field(default=False, description="Execute, report, then roll back."),
        ] = False,
        max_rows_per_statement: Annotated[
            int,
            Field(
                default=5,
                ge=1,
                description="Rows returned per SELECT or RETURNING; counts are always exact.",
            ),
        ] = 5,
        statement_timeout_ms: Annotated[
            int | None,
            Field(
                default=None,
                ge=100,
                description="Per-statement timeout for this call, up to the connection's "
                "maximum (see database_info).",
            ),
        ] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "execute_transaction"):
            return await execute_transaction_impl(
                db_of(ctx),
                deps,
                statements=statements,
                dry_run=dry_run,
                max_rows_per_statement=max_rows_per_statement,
                statement_timeout_ms=statement_timeout_ms,
            )
