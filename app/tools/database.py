"""Database-level metadata tools (L5)."""

from __future__ import annotations

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from app.catalog import metadata as catalog_metadata
from app.context import AppContext, ToolDeps
from app.db import exposure
from app.db.pool import Database
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.sql.policy import ddl_summary
from app.tools._shared import db_of, fetch_dicts, fetch_one, normalize_schema

READ_ONLY_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)


async def database_info_impl(db: Database, deps: ToolDeps) -> dict[str, Any]:
    """Database identity, size and the effective session settings.

    The policy in force for *this caller* is included alongside the database facts so an
    agent can see in one call why a write might be refused, rather than discovering it
    by attempting one. For a platform developer token that is the connection's policy;
    reporting the server's own environment there would claim read-only for a connection
    the administrator made writable.
    """
    sql, params = catalog_metadata.database_info()
    info = await fetch_one(db, sql, params) or {}
    principal = deps.principal
    policy = deps.policy
    async with db.read_transaction() as conn:
        api = await exposure.detect(db, conn, deps.api_exposed_schemas)
    info["server_policy"] = {
        "policy_source": (
            "database_connection" if policy.platform_managed else "server_environment"
        ),
        **({"connection": principal.connection_slug} if principal is not None else {}),
        "read_only": deps.read_only,
        "ddl_enabled": deps.ddl_enabled,
        # The same allow-list the SQL guard enforces, so what an agent reads here and what
        # the server accepts cannot disagree.
        "ddl": ddl_summary(policy),
        # What is enforced, which is the server's cap (see the README's Known limits).
        "max_result_rows": deps.limits.max_rows,
        "statement_timeout_ms": deps.statement_timeout_ms,
        # The most a write tool's statement_timeout_ms argument may ask for.
        "max_statement_timeout_ms": deps.max_statement_timeout_ms,
        "allowed_schemas": list(deps.allowed_schemas) or "all non-system schemas",
        "dangerous_tools_enabled": deps.dangerous_tools_enabled,
        # Where backup_rows / delete_rows(backup=true) keep copies; not reachable by SQL.
        "managed_backup_schema": deps.settings.managed_backup_schema,
        # Schemas an HTTP API serves; tables created there get row level security.
        "api_exposure": api.to_dict(),
    }
    if principal is not None:
        info["server_policy"]["reviewed_migrations"] = {
            "enabled": principal.migrations_enabled,
            "workflow": "propose_migration -> an administrator approves in the dashboard "
            "-> apply_migration",
        }
    stats = db.stats()
    modes = db.pool_modes()
    info["pools"] = {name: {**modes.get(name, {}), **counters} for name, counters in stats.items()}
    return info


async def postgres_version_impl(db: Database) -> dict[str, Any]:
    sql, params = catalog_metadata.postgres_version()
    return await fetch_one(db, sql, params) or {}


async def list_extensions_impl(db: Database) -> dict[str, Any]:
    sql, params = catalog_metadata.list_extensions()
    rows = await fetch_dicts(db, sql, params)
    outdated = [
        row["name"]
        for row in rows
        if row.get("available_version") and row["installed_version"] != row["available_version"]
    ]
    result: dict[str, Any] = {"extensions": rows, "count": len(rows)}
    if outdated:
        result["outdated"] = outdated
    return result


async def list_enum_types_impl(
    db: Database, deps: ToolDeps, *, schema: str | None = None
) -> dict[str, Any]:
    resolved = normalize_schema(schema, deps)
    sql, params = catalog_metadata.list_enum_types(
        schema=resolved, allowed=deps.allowed_schemas
    )
    rows = await fetch_dicts(db, sql, params)
    return {"enum_types": rows, "count": len(rows), "schema": resolved}


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    @mcp.tool(
        name="database_info",
        description=(
            "Database name, size, encoding, current role, and this server's active "
            "safety policy (read-only mode, row caps, allowed schemas)."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def database_info(ctx: Context[AppContext]) -> dict[str, Any]:
        async with error_boundary(translator, "database_info"):
            return await database_info_impl(db_of(ctx), deps)

    @mcp.tool(
        name="postgres_version",
        description=(
            "PostgreSQL version as text and as a comparable integer. Check this before "
            "using version-dependent SQL features."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def postgres_version(ctx: Context[AppContext]) -> dict[str, Any]:
        async with error_boundary(translator, "postgres_version"):
            return await postgres_version_impl(db_of(ctx))

    @mcp.tool(
        name="list_extensions",
        description=(
            "Installed extensions with installed and available versions. Check here "
            "before using pgvector, PostGIS, pg_stat_statements and similar."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_extensions(ctx: Context[AppContext]) -> dict[str, Any]:
        async with error_boundary(translator, "list_extensions"):
            return await list_extensions_impl(db_of(ctx))

    @mcp.tool(
        name="list_enum_types",
        description=(
            "Enum types with their valid labels in declaration order. Call this before "
            "filtering or inserting an enum column: an invalid label is an error, not an "
            "empty result."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_enum_types(
        ctx: Context[AppContext],
        schema: Annotated[
            str | None,
            Field(default=None, description="Restrict to one schema. Omit for all."),
        ] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_enum_types"):
            return await list_enum_types_impl(db_of(ctx), deps, schema=schema)

