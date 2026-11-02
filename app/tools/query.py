"""Data-access and query-analysis tools (L5).

Six tools, three of which overlap by design because §9 names them all. The descriptions
carry the disambiguation, since that is what an agent actually reads:

* ``read_table`` — paginated rows from one table. No SQL to write, so no SQL to get wrong.
* ``query_table`` — the same, plus structured comparison filters. Still no SQL.
* ``execute_sql`` — arbitrary SQL, for anything the other two cannot express (joins,
  aggregates, window functions).

``read_table`` and ``query_table`` share one implementation; the difference is only which
arguments are exposed.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import BaseModel, Field

from app.context import AppContext, ToolDeps
from app.db.execute import Limits, execute_sql_statement, explain, run_read_query
from app.db.pool import Database
from app.exceptions import IdentifierError
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.sql.identifiers import (
    column_list,
    qualified_name,
    quote_identifier,
    validate_order_direction,
)
from app.sql.policy import SqlPolicy
from app.tools._shared import db_of, fetch_one, require_columns, require_relation

READ_ONLY_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)

# Operators an agent may use in a structured filter, mapped to SQL. An allow-list, not
# an escape routine: the operator lands in SQL as a literal fragment, so it must come
# from this table and never from caller input.
_OPERATORS: dict[str, str] = {
    "eq": "=",
    "ne": "<>",
    "lt": "<",
    "lte": "<=",
    "gt": ">",
    "gte": ">=",
    "like": "LIKE",
    "ilike": "ILIKE",
    "in": "= ANY",
    "is_null": "IS NULL",
    "is_not_null": "IS NOT NULL",
}

FilterOperator = Literal[
    "eq", "ne", "lt", "lte", "gt", "gte", "like", "ilike", "in", "is_null", "is_not_null"
]


class ColumnFilter(BaseModel):
    """One structured predicate.

    A model rather than a raw SQL string so a filter can never carry a subquery, an
    ``OR 1=1``, or a comment. The value always becomes a bound parameter.
    """

    column: str = Field(description="Column name, case-sensitive.")
    operator: FilterOperator = Field(default="eq", description="Comparison operator.")
    value: Any = Field(
        default=None,
        description=(
            "Value to compare against. A list for the 'in' operator; omitted for "
            "'is_null' and 'is_not_null'."
        ),
    )


# --- implementations -------------------------------------------------------------------


async def read_rows_impl(
    db: Database,
    deps: ToolDeps,
    *,
    schema: str,
    table: str,
    columns: list[str] | None = None,
    filters: list[ColumnFilter] | None = None,
    order_by: str | None = None,
    order_direction: str = "ASC",
    limit: int | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    """Shared implementation for ``read_table`` and ``query_table``.

    Builds SQL from validated pieces: every identifier is checked against the catalog and
    then quoted, every operator comes from the allow-list, and every value is a bound
    parameter. There is no path by which caller text becomes SQL syntax.
    """
    await require_relation(db, schema, table, deps=deps)

    referenced = list(columns or [])
    if filters:
        referenced += [f.column for f in filters]
    if order_by:
        referenced.append(order_by)
    await require_columns(db, schema, table, referenced, what="read")

    select_clause = column_list(columns) if columns else "*"
    where_sql, params = _build_where(filters or [])

    sql = f"SELECT {select_clause} FROM {qualified_name(schema, table)}"
    if where_sql:
        sql += f" WHERE {where_sql}"
    if order_by:
        sql += f" ORDER BY {quote_identifier(order_by)} {validate_order_direction(order_direction)}"

    effective = deps.limits.with_rows(limit)

    # OFFSET/LIMIT are bound parameters too, so a huge value is a value error rather
    # than malformed SQL.
    params.append(effective.max_rows + 1)
    sql += f" LIMIT ${len(params)}"
    if offset:
        params.append(offset)
        sql += f" OFFSET ${len(params)}"

    # The +1 was added to the SQL limit to detect truncation; run_read_query applies the
    # real cap when building the result.
    result = await run_read_query(
        db, sql, params=params, limits=effective, log_sql=deps.settings.log_sql
    )
    payload = result.to_dict()
    payload["schema"] = schema
    payload["table"] = table
    if offset:
        payload["offset"] = offset
    return payload


def _build_where(filters: list[ColumnFilter]) -> tuple[str, list[Any]]:
    """Render structured filters into a parameterized WHERE clause."""
    clauses: list[str] = []
    params: list[Any] = []

    for item in filters:
        column = quote_identifier(item.column)
        operator = item.operator

        if operator in ("is_null", "is_not_null"):
            clauses.append(f"{column} {_OPERATORS[operator]}")
            continue

        if operator == "in":
            if not isinstance(item.value, list) or not item.value:
                raise IdentifierError(
                    f"the 'in' operator on {item.column!r} needs a non-empty list value"
                )
            params.append(item.value)
            clauses.append(f"{column} = ANY(${len(params)})")
            continue

        if item.value is None:
            raise IdentifierError(
                f"operator {operator!r} on {item.column!r} needs a value; use 'is_null' "
                "to test for NULL"
            )
        params.append(item.value)
        clauses.append(f"{column} {_OPERATORS[operator]} ${len(params)}")

    return " AND ".join(clauses), params


async def count_rows_impl(
    db: Database,
    deps: ToolDeps,
    *,
    schema: str,
    table: str,
    filters: list[ColumnFilter] | None = None,
) -> dict[str, Any]:
    """Exact row count.

    Exact, and therefore potentially slow: PostgreSQL has no stored row count, so this
    scans. ``list_tables`` reports the planner's estimate for when approximate is enough,
    and the response says which this is so an agent can choose next time.
    """
    await require_relation(db, schema, table, deps=deps)
    if filters:
        await require_columns(
            db, schema, table, [f.column for f in filters], what="count filter"
        )

    where_sql, params = _build_where(filters or [])
    sql = f"SELECT count(*) AS count FROM {qualified_name(schema, table)}"
    if where_sql:
        sql += f" WHERE {where_sql}"

    row = await fetch_one(db, sql, params)
    return {
        "schema": schema,
        "table": table,
        "count": int(row["count"]) if row else 0,
        "exact": True,
        "filtered": bool(filters),
    }


async def execute_sql_impl(
    db: Database,
    deps: ToolDeps,
    *,
    sql: str,
    limit: int | None = None,
    statement_timeout_ms: int | None = None,
) -> dict[str, Any]:
    result = await execute_sql_statement(
        db,
        sql,
        policy=deps.policy,
        limits=deps.limits.with_rows(limit),
        log_sql=deps.settings.log_sql,
        statement_timeout_ms=deps.write_timeout_ms(statement_timeout_ms),
        api_schemas=deps.api_exposed_schemas,
    )
    return result.to_dict()


async def explain_impl(
    db: Database, deps: ToolDeps, *, sql: str, analyze: bool
) -> dict[str, Any]:
    return await explain(
        db,
        sql,
        policy=deps.policy,
        analyze=analyze,
        settings=deps.settings,
        dangerous_tools_enabled=deps.dangerous_tools_enabled,
    )


# --- registration ----------------------------------------------------------------------


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    max_rows = deps.settings.max_result_rows
    policy: SqlPolicy = deps.policy
    limits: Limits = deps.limits
    del limits  # captured via deps; named here for readability of the intent

    is_multi_tenant = bool(deps.settings.platform_database_url.get_secret_value().strip())
    if is_multi_tenant:
        write_note = (
            "SELECT is always accepted. INSERT, UPDATE and DELETE are accepted if your "
            "assigned database connection has write access enabled; CREATE and DROP, and "
            "a fixed set of ALTER TABLE forms, only if it also allows schema changes "
            "(DDL). database_info lists exactly what applies to you."
        )
        read_only_hint = False
    else:
        write_note = (
            "This server is read-only: only SELECT statements are accepted."
            if policy.read_only
            else "INSERT, UPDATE and DELETE are also accepted."
        )
        read_only_hint = policy.read_only

    @mcp.tool(
        name="execute_sql",
        description=(
            "Run a SQL statement. Use for joins, aggregates and anything read_table or "
            f"query_table cannot express. {write_note} One statement per call; results "
            f"are capped at {max_rows} rows."
        ),
        annotations=ToolAnnotations(
            read_only_hint=read_only_hint,
            destructive_hint=False,
            open_world_hint=False,
        ),
    )
    async def execute_sql(
        ctx: Context[AppContext],
        sql: Annotated[
            str,
            Field(
                description=(
                    "A single SQL statement. Chained statements, EXPLAIN, SET, COPY and "
                    "maintenance commands are refused; use explain_query to see a plan."
                ),
                min_length=1,
            ),
        ],
        limit: Annotated[
            int | None,
            Field(
                default=None,
                description=(
                    "Maximum rows to return. The server's configured cap still "
                    "applies and is stated in this tool's description."
                ),
                ge=1,
            ),
        ] = None,
        statement_timeout_ms: Annotated[
            int | None,
            Field(
                default=None,
                ge=100,
                description=(
                    "Timeout for a write statement, up to the connection's maximum. "
                    "Reads always use the default."
                ),
            ),
        ] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "execute_sql"):
            return await execute_sql_impl(
                db_of(ctx),
                deps,
                sql=sql,
                limit=limit,
                statement_timeout_ms=statement_timeout_ms,
            )

    @mcp.tool(
        name="read_table",
        description=(
            "Read rows from one table with paging and optional ordering. Simplest way to "
            "look at data; use query_table to filter, or execute_sql to join."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def read_table(
        ctx: Context[AppContext],
        schema: Annotated[str, Field(description="Schema name, case-sensitive.")],
        table: Annotated[str, Field(description="Table or view name, case-sensitive.")],
        columns: Annotated[
            list[str] | None,
            Field(default=None, description="Columns to return. Omit for all columns."),
        ] = None,
        order_by: Annotated[
            str | None,
            Field(default=None, description="Column to sort by. Required for stable paging."),
        ] = None,
        order_direction: Annotated[
            Literal["ASC", "DESC"], Field(default="ASC", description="Sort direction.")
        ] = "ASC",
        limit: Annotated[
            int | None,
            Field(
                default=None,
                description=(
                    "Rows to return. The server's configured cap still applies."
                ),
                ge=1,
            ),
        ] = None,
        offset: Annotated[
            int, Field(default=0, description="Rows to skip, for paging.", ge=0)
        ] = 0,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "read_table"):
            return await read_rows_impl(
                db_of(ctx),
                deps,
                schema=schema,
                table=table,
                columns=columns,
                order_by=order_by,
                order_direction=order_direction,
                limit=limit,
                offset=offset,
            )

    @mcp.tool(
        name="query_table",
        description=(
            "Read rows from one table with structured column filters, no SQL required. "
            "Filters are combined with AND; use execute_sql for OR, joins or aggregates."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def query_table(
        ctx: Context[AppContext],
        schema: Annotated[str, Field(description="Schema name, case-sensitive.")],
        table: Annotated[str, Field(description="Table or view name, case-sensitive.")],
        filters: Annotated[
            list[ColumnFilter] | None,
            Field(default=None, description="Predicates, combined with AND."),
        ] = None,
        columns: Annotated[
            list[str] | None,
            Field(default=None, description="Columns to return. Omit for all columns."),
        ] = None,
        order_by: Annotated[
            str | None, Field(default=None, description="Column to sort by.")
        ] = None,
        order_direction: Annotated[
            Literal["ASC", "DESC"], Field(default="ASC", description="Sort direction.")
        ] = "ASC",
        limit: Annotated[
            int | None,
            Field(
                default=None,
                description=(
                    "Rows to return. The server's configured cap still applies."
                ),
                ge=1,
            ),
        ] = None,
        offset: Annotated[
            int, Field(default=0, description="Rows to skip, for paging.", ge=0)
        ] = 0,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "query_table"):
            return await read_rows_impl(
                db_of(ctx),
                deps,
                schema=schema,
                table=table,
                columns=columns,
                filters=filters,
                order_by=order_by,
                order_direction=order_direction,
                limit=limit,
                offset=offset,
            )

    @mcp.tool(
        name="count_rows",
        description=(
            "Exact row count for a table, with optional filters. Scans the table, so "
            "prefer the estimate from list_tables when approximate is good enough."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def count_rows(
        ctx: Context[AppContext],
        schema: Annotated[str, Field(description="Schema name, case-sensitive.")],
        table: Annotated[str, Field(description="Table or view name, case-sensitive.")],
        filters: Annotated[
            list[ColumnFilter] | None,
            Field(default=None, description="Predicates, combined with AND."),
        ] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "count_rows"):
            return await count_rows_impl(
                db_of(ctx), deps, schema=schema, table=table, filters=filters
            )

    @mcp.tool(
        name="explain_query",
        description=(
            "Query plan for a SELECT without running it. Use first when diagnosing a "
            "slow query; analyze_query adds real timings but executes the query."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def explain_query(
        ctx: Context[AppContext],
        sql: Annotated[
            str,
            Field(
                description=(
                    "The SELECT statement to plan. Pass the query itself, not an "
                    "EXPLAIN statement."
                ),
                min_length=1,
            ),
        ],
    ) -> dict[str, Any]:
        async with error_boundary(translator, "explain_query"):
            return await explain_impl(db_of(ctx), deps, sql=sql, analyze=False)

    # Registered once for every caller, so in platform mode the description cannot
    # state one connection's setting; it points at where the answer is instead.
    if is_multi_tenant:
        analyze_note = (
            "Available only if your database connection has dangerous tools enabled "
            "(see database_info)."
        )
    else:
        analyze_note = (
            "Enabled."
            if deps.settings.enable_dangerous_tools
            else "Currently disabled; set ENABLE_DANGEROUS_TOOLS=true to allow it."
        )

    @mcp.tool(
        name="analyze_query",
        description=(
            "Query plan with real execution timings and buffer counts. This RUNS the "
            f"query, so it costs the same as running it and ignores row limits. {analyze_note} "
            "Use explain_query unless you specifically need actual-vs-estimated rows."
        ),
        annotations=ToolAnnotations(
            # Not marked read-only: it executes the statement, and a client showing the
            # user "this tool only reads" would be misleading about the cost.
            read_only_hint=False,
            destructive_hint=False,
            open_world_hint=False,
        ),
    )
    async def analyze_query(
        ctx: Context[AppContext],
        sql: Annotated[
            str,
            Field(
                description="The SELECT statement to execute and measure.",
                min_length=1,
            ),
        ],
    ) -> dict[str, Any]:
        async with error_boundary(translator, "analyze_query"):
            return await explain_impl(db_of(ctx), deps, sql=sql, analyze=True)

