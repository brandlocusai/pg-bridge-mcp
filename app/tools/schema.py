"""Schema introspection tools (L5).

Ten tools. Each is a thin adapter over an implementation function that takes a
``Database`` and plain arguments, so the logic is unit-testable without the SDK and the
adapter is the only thing that would change if ``Context`` changes shape again.

Tool descriptions are one line each. With 27 tools, a paragraph per tool would add
thousands of tokens to *every* request an agent makes; argument documentation lives in
the JSON schema (from the ``Field`` descriptions) where a client shows it on demand.
Descriptions do, however, always say which sibling tool to prefer, because near-synonym
tools are the main way an agent picks the wrong one.
"""

from __future__ import annotations

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from app.catalog import indexes as catalog_indexes
from app.catalog import tables as catalog_tables
from app.context import AppContext, ToolDeps
from app.db.pool import Database
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.tools._shared import (
    check_schema_allowed,
    db_of,
    fetch_dicts,
    fetch_one,
    normalize_schema,
    require_relation,
)

# Every tool in this module only reads. `open_world_hint=False` tells a client the tool
# operates on a closed, known system rather than the open internet.
READ_ONLY_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)

SchemaArg = Annotated[
    str, Field(description="Schema name, case-sensitive, e.g. 'public'.", min_length=1)
]
OptionalSchemaArg = Annotated[
    str | None,
    Field(
        default=None,
        description="Restrict to one schema. Omit to cover all non-system schemas.",
    ),
]
TableArg = Annotated[
    str, Field(description="Table or view name, case-sensitive.", min_length=1)
]
OptionalTableArg = Annotated[
    str | None,
    Field(default=None, description="Restrict to one table. Omit for the whole schema."),
]


# --- implementations -------------------------------------------------------------------


async def list_schemas_impl(
    db: Database, deps: ToolDeps, *, include_system: bool = False
) -> dict[str, Any]:
    sql, params = catalog_tables.list_schemas(
        include_system=include_system, allowed=deps.allowed_schemas
    )
    schemas = await fetch_dicts(db, sql, params)
    return {"schemas": schemas, "count": len(schemas)}


async def list_tables_impl(
    db: Database, deps: ToolDeps, *, schema: str | None = None
) -> dict[str, Any]:
    resolved = normalize_schema(schema, deps)
    sql, params = catalog_tables.list_tables(
        schema=resolved, include_system=False, allowed=deps.allowed_schemas
    )
    rows = await fetch_dicts(db, sql, params)
    return {"tables": rows, "count": len(rows), "schema": resolved}


async def list_views_impl(
    db: Database, deps: ToolDeps, *, schema: str | None = None, include_definition: bool = False
) -> dict[str, Any]:
    resolved = normalize_schema(schema, deps)
    sql, params = catalog_tables.list_views(
        schema=resolved, include_system=False, allowed=deps.allowed_schemas
    )
    rows = await fetch_dicts(db, sql, params)
    if not include_definition:
        # View bodies are large and usually irrelevant to picking a view; opt in.
        for row in rows:
            row.pop("definition", None)
    return {"views": rows, "count": len(rows), "schema": resolved}


async def list_columns_impl(
    db: Database, deps: ToolDeps, *, schema: str, table: str
) -> dict[str, Any]:
    await require_relation(db, schema, table, deps=deps)
    sql, params = catalog_tables.list_columns(schema=schema, table=table)
    rows = await fetch_dicts(db, sql, params)
    return {"schema": schema, "table": table, "columns": rows, "count": len(rows)}


async def list_indexes_impl(
    db: Database, deps: ToolDeps, *, schema: str, table: str | None = None
) -> dict[str, Any]:
    check_schema_allowed(schema, deps)
    sql, params = catalog_indexes.list_indexes(schema=schema, table=table)
    rows = await fetch_dicts(db, sql, params)
    return {"schema": schema, "table": table, "indexes": rows, "count": len(rows)}


async def list_constraints_impl(
    db: Database, deps: ToolDeps, *, schema: str, table: str | None = None
) -> dict[str, Any]:
    check_schema_allowed(schema, deps)
    sql, params = catalog_indexes.list_constraints(schema=schema, table=table)
    rows = await fetch_dicts(db, sql, params)
    return {"schema": schema, "table": table, "constraints": rows, "count": len(rows)}


async def list_foreign_keys_impl(
    db: Database, deps: ToolDeps, *, schema: str, table: str | None = None
) -> dict[str, Any]:
    check_schema_allowed(schema, deps)
    sql, params = catalog_indexes.list_foreign_keys(schema=schema, table=table)
    rows = await fetch_dicts(db, sql, params)
    return {"schema": schema, "table": table, "foreign_keys": rows, "count": len(rows)}


async def list_triggers_impl(
    db: Database, deps: ToolDeps, *, schema: str, table: str | None = None
) -> dict[str, Any]:
    check_schema_allowed(schema, deps)
    sql, params = catalog_indexes.list_triggers(schema=schema, table=table)
    rows = await fetch_dicts(db, sql, params)
    return {"schema": schema, "table": table, "triggers": rows, "count": len(rows)}


async def list_functions_impl(
    db: Database, deps: ToolDeps, *, schema: str | None = None
) -> dict[str, Any]:
    resolved = normalize_schema(schema, deps)
    from app.catalog import metadata as catalog_metadata

    sql, params = catalog_metadata.list_functions(
        schema=resolved, allowed=deps.allowed_schemas
    )
    rows = await fetch_dicts(db, sql, params)
    return {"functions": rows, "count": len(rows), "schema": resolved}


async def describe_table_impl(
    db: Database, deps: ToolDeps, *, schema: str, table: str
) -> dict[str, Any]:
    """Everything about one relation, in a single tool call.

    Composed here rather than leaving an agent to call five separate tools, because
    round-trips dominate an agent loop: understanding one table should cost one call, not
    six. The per-aspect tools remain available for when only one facet is wanted.
    """
    kind = await require_relation(db, schema, table, deps=deps)

    meta_sql, meta_params = catalog_tables.table_comment(schema=schema, table=table)
    columns_sql, columns_params = catalog_tables.list_columns(schema=schema, table=table)
    pk_sql, pk_params = catalog_indexes.primary_key(schema=schema, table=table)
    fk_sql, fk_params = catalog_indexes.list_foreign_keys(schema=schema, table=table)
    idx_sql, idx_params = catalog_indexes.list_indexes(schema=schema, table=table)
    con_sql, con_params = catalog_indexes.list_constraints(schema=schema, table=table)

    meta = await fetch_one(db, meta_sql, meta_params) or {}
    columns = await fetch_dicts(db, columns_sql, columns_params)
    pk_row = await fetch_one(db, pk_sql, pk_params)
    foreign_keys = await fetch_dicts(db, fk_sql, fk_params)
    index_rows = await fetch_dicts(db, idx_sql, idx_params)
    constraints = await fetch_dicts(db, con_sql, con_params)

    return {
        "schema": schema,
        "table": table,
        "kind": meta.get("kind", kind),
        "comment": meta.get("comment"),
        "estimated_rows": meta.get("estimated_rows"),
        "total_size": meta.get("total_size"),
        "row_level_security": meta.get("row_level_security"),
        "columns": columns,
        "primary_key": (pk_row or {}).get("columns") or [],
        "foreign_keys": foreign_keys,
        "indexes": index_rows,
        "constraints": constraints,
    }


# --- registration ----------------------------------------------------------------------


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    """Attach the schema tools to a server instance.

    A function rather than import-time decorators, so the same process can build several
    servers with different configurations — which is exactly what the tool-surface tests
    do.
    """

    @mcp.tool(
        name="list_schemas",
        description="List database schemas. Start here when exploring an unknown database.",
        annotations=READ_ONLY_TOOL,
    )
    async def list_schemas(
        ctx: Context[AppContext],
        include_system: Annotated[
            bool,
            Field(default=False, description="Include PostgreSQL's own internal schemas."),
        ] = False,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_schemas"):
            return await list_schemas_impl(db_of(ctx), deps, include_system=include_system)

    @mcp.tool(
        name="list_tables",
        description=(
            "List tables with row estimates and sizes. Use after list_schemas; "
            "for one table's full structure use describe_table."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_tables(
        ctx: Context[AppContext], schema: OptionalSchemaArg = None
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_tables"):
            return await list_tables_impl(db_of(ctx), deps, schema=schema)

    @mcp.tool(
        name="describe_table",
        description=(
            "Full structure of one table in a single call: columns, types, primary key, "
            "foreign keys, indexes and constraints. Prefer this over the individual "
            "list_columns / list_indexes / list_constraints tools."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def describe_table(
        ctx: Context[AppContext], schema: SchemaArg, table: TableArg
    ) -> dict[str, Any]:
        async with error_boundary(translator, "describe_table"):
            return await describe_table_impl(db_of(ctx), deps, schema=schema, table=table)

    @mcp.tool(
        name="list_columns",
        description=(
            "Columns of one table with types, nullability and defaults. "
            "describe_table returns this plus keys and indexes in one call."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_columns(
        ctx: Context[AppContext], schema: SchemaArg, table: TableArg
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_columns"):
            return await list_columns_impl(db_of(ctx), deps, schema=schema, table=table)

    @mcp.tool(
        name="list_indexes",
        description=(
            "Indexes with definitions, sizes and uniqueness. Use when diagnosing query "
            "performance; index_stats additionally reports how often each is used."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_indexes(
        ctx: Context[AppContext], schema: SchemaArg, table: OptionalTableArg = None
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_indexes"):
            return await list_indexes_impl(db_of(ctx), deps, schema=schema, table=table)

    @mcp.tool(
        name="list_constraints",
        description=(
            "All constraints (primary key, unique, check, exclusion, foreign key) with "
            "their definitions. Use list_foreign_keys for relationships specifically."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_constraints(
        ctx: Context[AppContext], schema: SchemaArg, table: OptionalTableArg = None
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_constraints"):
            return await list_constraints_impl(db_of(ctx), deps, schema=schema, table=table)

    @mcp.tool(
        name="list_foreign_keys",
        description=(
            "Foreign keys with both sides resolved and ON DELETE/UPDATE actions. "
            "Use this to learn how to join tables."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_foreign_keys(
        ctx: Context[AppContext], schema: SchemaArg, table: OptionalTableArg = None
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_foreign_keys"):
            return await list_foreign_keys_impl(db_of(ctx), deps, schema=schema, table=table)

    @mcp.tool(
        name="list_views",
        description=(
            "List views and materialized views, flagged by kind. Query them like tables "
            "with read_table or execute_sql."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_views(
        ctx: Context[AppContext],
        schema: OptionalSchemaArg = None,
        include_definition: Annotated[
            bool,
            Field(default=False, description="Include each view's SQL body (can be large)."),
        ] = False,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_views"):
            return await list_views_impl(
                db_of(ctx), deps, schema=schema, include_definition=include_definition
            )

    @mcp.tool(
        name="list_functions",
        description=(
            "User-defined functions and procedures with signatures. "
            "Extension-owned functions are excluded."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_functions(
        ctx: Context[AppContext], schema: OptionalSchemaArg = None
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_functions"):
            return await list_functions_impl(db_of(ctx), deps, schema=schema)

    @mcp.tool(
        name="list_triggers",
        description=(
            "User-defined triggers with timing, events and function. Internal "
            "foreign-key triggers are excluded."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def list_triggers(
        ctx: Context[AppContext], schema: SchemaArg, table: OptionalTableArg = None
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_triggers"):
            return await list_triggers_impl(db_of(ctx), deps, schema=schema, table=table)

