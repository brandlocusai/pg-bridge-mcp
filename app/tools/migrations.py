"""Reviewed migrations (L5): an agent proposes, an administrator approves, the agent applies.

The one path by which SQL this server cannot analyse - function bodies, policies, DO
blocks, extensions - reaches a database, so it is gated three ways:

* the connection must have "Allow reviewed migrations" switched on (and be read-write);
  otherwise these tools are not even listed;
* ``propose_migration`` refuses anything below the floor in ``app/sql/migration.py``,
  dry-runs the file against the database (executes, then rolls back) and stores it, bound
  to the SHA-256 of its text, for review;
* ``apply_migration`` runs only a migration an administrator approved in the dashboard,
  only if its stored text still has the approved hash, once.

A connection with "Skip admin approval" on drops the human step: ``propose_migration``
still checks and dry-runs the file, then stores it approved, so the agent can apply it
straight away. The floor, the dry run, the hash binding and apply-once all still hold.

Only Brandlocus developer tokens can use them: the review happens in the control plane,
per connection, so there is nothing to bind an approval to for a static secret.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from app.config.logging import get_logger
from app.context import AppContext, Principal, ToolDeps
from app.db.execute import client_timeout_for
from app.db.migration import run_migration
from app.db.pool import Database
from app.db.results import coerce_value
from app.exceptions import FeatureDisabledError, InvalidArgumentError, StatementFailed
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.platform.migrations import MigrationStore
from app.sql.migration import plan_migration
from app.tools._shared import db_of, statement_timeout_field

log = get_logger(__name__)

MIGRATION_TOOLS: frozenset[str] = frozenset(
    {"propose_migration", "apply_migration", "list_migrations"}
)

PROPOSE_TOOL = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
APPLY_TOOL = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
)
LIST_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)


def require_migrations(deps: ToolDeps) -> Principal:
    principal = deps.principal
    if principal is None or not principal.connection_id:
        raise FeatureDisabledError(
            "reviewed migrations need a Brandlocus developer token: an administrator "
            "reviews each one in the dashboard, for a specific database connection."
        )
    if not principal.migrations_enabled:
        raise FeatureDisabledError(
            "reviewed migrations are not enabled for this database connection. An "
            "administrator can turn on 'Allow reviewed migrations' (it needs Read & Write)."
        )
    return principal


async def propose_migration_impl(
    db: Database,
    deps: ToolDeps,
    store: MigrationStore,
    *,
    name: str,
    sql: str,
    statement_timeout_ms: int | None = None,
) -> dict[str, Any]:
    principal = require_migrations(deps)
    name = name.strip()
    if not name or len(name) > 200:
        raise InvalidArgumentError("give the migration a name of 1 to 200 characters.")

    plan = plan_migration(sql, deps.policy)
    timeout_ms = deps.write_timeout_ms(statement_timeout_ms)
    # Must apply cleanly to the database as it is now, or it is not worth a review.
    report = await run_migration(
        db,
        plan,
        dry_run=True,
        statement_timeout_ms=timeout_ms,
        client_timeout=client_timeout_for(timeout_ms, db.client_timeout),
        api_schemas=deps.api_exposed_schemas,
    )
    stored = await store.propose(
        connection_id=str(principal.connection_id),
        token_id=principal.token_id,
        user_id=principal.user_id,
        name=name,
        sql=sql,
        statement_count=len(plan.statements),
        warnings=list(plan.warnings),
        dry_run=report,
        auto_approve=principal.migrations_auto_approved,
    )
    migration_id = stored["id"]
    if stored["status"] == "approved":
        next_step = (
            f"This connection skips admin review, so migration {migration_id} is already "
            "approved. Check the dry run above, then call "
            f"apply_migration(migration_id='{migration_id}'). Nothing has been applied."
        )
    else:
        next_step = (
            f"An administrator must review and approve migration {migration_id} in the "
            "Brandlocus dashboard (Migrations). Then call "
            f"apply_migration(migration_id='{migration_id}'). Nothing has been applied."
        )
    return {
        "migration": {
            "id": migration_id,
            "name": name,
            "status": stored["status"],
            "sql_sha256": plan.sha256,
            "statements": len(plan.statements),
        },
        "warnings": list(plan.warnings),
        "dry_run": report["statements"],
        "next": next_step,
    }


async def apply_migration_impl(
    db: Database,
    deps: ToolDeps,
    store: MigrationStore,
    *,
    migration_id: str,
    statement_timeout_ms: int | None = None,
) -> dict[str, Any]:
    principal = require_migrations(deps)
    timeout_ms = deps.write_timeout_ms(statement_timeout_ms)
    claimed = await store.claim(
        connection_id=str(principal.connection_id),
        migration_id=migration_id,
        token_id=principal.token_id,
    )
    try:
        # Re-checked now, not trusted from proposal time: the floor or the connection's
        # schemas may have changed since.
        plan = plan_migration(claimed["sql"], deps.policy)
        report = await run_migration(
            db,
            plan,
            dry_run=False,
            statement_timeout_ms=timeout_ms,
            client_timeout=client_timeout_for(timeout_ms, db.client_timeout),
            api_schemas=deps.api_exposed_schemas,
        )
    except Exception as exc:
        failure: dict[str, Any] = {"error": type(exc).__name__}
        original: BaseException = exc
        if isinstance(exc, StatementFailed):
            failure["failed_statement"] = exc.index
            original = exc.original
            failure["error"] = type(original).__name__
        sqlstate = getattr(original, "sqlstate", None)
        if sqlstate:
            failure["sqlstate"] = sqlstate
        await _record(store, claimed["id"], "failed", failure)
        raise

    recorded = await _record(store, claimed["id"], "applied", report)
    result: dict[str, Any] = {
        "migration": {"id": claimed["id"], "name": claimed["name"], "status": "applied"},
        **report,
    }
    if not recorded:
        result["warning"] = (
            "The migration was applied, but the platform database could not record it; "
            "the dashboard will show it as applying."
        )
    return result


async def _record(
    store: MigrationStore, migration_id: str, status: str, result: dict[str, Any]
) -> bool:
    try:
        await store.finish(migration_id=migration_id, status=status, result=result)
    except Exception as exc:
        log.error("migration_status_not_recorded", status=status, error=type(exc).__name__)
        return False
    return True


async def list_migrations_impl(
    deps: ToolDeps, store: MigrationStore, *, status: str | None = None, limit: int = 20
) -> dict[str, Any]:
    principal = require_migrations(deps)
    rows = await store.list(
        connection_id=str(principal.connection_id), status=status, limit=limit
    )
    migrations = [{k: coerce_value(v, max_chars=2_000) for k, v in row.items()} for row in rows]
    return {"migrations": migrations, "count": len(migrations)}


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    store = deps.migration_store
    if store is None:
        return  # standalone mode: there is no control plane to review in

    @mcp.tool(
        name="propose_migration",
        description=(
            "Submit a migration file (functions, policies, DO blocks allowed). It is "
            "checked, dry-run against the database and stored for an administrator's "
            "review, or approved at once where the connection skips review. Nothing is "
            "applied until apply_migration is called."
        ),
        annotations=PROPOSE_TOOL,
    )
    async def propose_migration(
        ctx: Context[AppContext],
        name: Annotated[str, Field(description="Short name, e.g. 20261102_alert_digest.")],
        sql: Annotated[str, Field(description="The whole migration, as a SQL file.", min_length=1)],
        statement_timeout_ms: Annotated[int | None, statement_timeout_field()] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "propose_migration"):
            return await propose_migration_impl(
                db_of(ctx),
                deps,
                store,
                name=name,
                sql=sql,
                statement_timeout_ms=statement_timeout_ms,
            )

    @mcp.tool(
        name="apply_migration",
        description=(
            "Apply an approved migration (by an administrator, or automatically where the "
            "connection skips review), exactly as approved, in one transaction. Refused "
            "while pending, after rejection, or if already applied."
        ),
        annotations=APPLY_TOOL,
    )
    async def apply_migration(
        ctx: Context[AppContext],
        migration_id: Annotated[str, Field(description="Id from propose_migration.")],
        statement_timeout_ms: Annotated[int | None, statement_timeout_field()] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "apply_migration"):
            return await apply_migration_impl(
                db_of(ctx),
                deps,
                store,
                migration_id=migration_id,
                statement_timeout_ms=statement_timeout_ms,
            )

    @mcp.tool(
        name="list_migrations",
        description="This connection's migrations with their review status, newest first.",
        annotations=LIST_TOOL,
    )
    async def list_migrations(
        ctx: Context[AppContext],
        status: Annotated[
            Literal["pending", "approved", "rejected", "applying", "applied", "failed"] | None,
            Field(default=None, description="Only this status."),
        ] = None,
        limit: Annotated[int, Field(default=20, ge=1, le=100, description="Most to list.")] = 20,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_migrations"):
            return await list_migrations_impl(deps, store, status=status, limit=limit)
