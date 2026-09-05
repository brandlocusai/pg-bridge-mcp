"""Structured write tools (L5).

Registered **only** when the ``WRITE`` capability is enabled, so on a read-only server
these do not appear in ``tools/list`` at all. That is an honesty measure rather than a
security control — the safety layers are what actually prevent writes — but it stops an
agent wasting turns on calls that must fail.

These tools take structured arguments and never a SQL fragment. Values are always bound
parameters; identifiers are validated against ``pg_catalog`` and then quoted. So there is
no input through which caller text becomes SQL syntax.

The one non-obvious rule: ``update_rows`` and ``delete_rows`` **require a non-empty
filter** unless ``all_rows=True`` is passed explicitly. A model that omits a ``where``
clause by accident should not silently rewrite an entire table, and making the
whole-table case an explicit, separately-named argument means the destructive intent has
to be stated.
"""

from __future__ import annotations

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from app.context import AppContext, ToolDeps
from app.db.pool import Database
from app.db.results import build_result, parse_command_tag
from app.exceptions import IdentifierError, ReadOnlyViolationError
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.sql.identifiers import column_list, qualified_name, quote_identifier
from app.tools._shared import db_of, require_columns, require_relation
from app.tools.query import ColumnFilter, _build_where

WRITE_TOOL = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
DESTRUCTIVE_TOOL = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
)

# A single call should not be able to rewrite an unbounded number of rows by accident.
MAX_ROWS_PER_CALL = 1_000


async def insert_rows_impl(
    db: Database,
    deps: ToolDeps,
    *,
    schema: str,
    table: str,
    rows: list[dict[str, Any]],
    returning: list[str] | None = None,
    on_conflict_do_nothing: bool = False,
) -> dict[str, Any]:
    """Insert rows in one transaction.

    All rows must share a column set. That is a deliberate restriction: a multi-row
    ``INSERT`` with differing columns would need either several statements (no longer
    atomic in one round trip) or per-row column defaults resolved here, and neither is
    worth the ambiguity. The error message says exactly what to do instead.
    """
    if not rows:
        raise IdentifierError("no rows were provided to insert")
    if len(rows) > MAX_ROWS_PER_CALL:
        raise IdentifierError(
            f"{len(rows)} rows exceeds the per-call maximum of {MAX_ROWS_PER_CALL}. "
            "Split the insert into batches."
        )

    columns = list(rows[0].keys())
    if not columns:
        raise IdentifierError("the first row has no columns")

    for index, row in enumerate(rows[1:], start=2):
        if list(row.keys()) != columns:
            raise IdentifierError(
                f"row {index} has a different column set from row 1. Every row in one "
                "insert_rows call must use the same columns; issue separate calls for "
                "different column sets."
            )

    await require_relation(db, schema, table, deps=deps)
    await require_columns(db, schema, table, columns, what="insert")
    if returning:
        await require_columns(db, schema, table, returning, what="returning")

    # Build one multi-row VALUES list with a placeholder per value, so the whole insert
    # is a single atomic statement and every value stays a bound parameter.
    params: list[Any] = []
    tuples: list[str] = []
    for row in rows:
        placeholders: list[str] = []
        for column in columns:
            params.append(row[column])
            placeholders.append(f"${len(params)}")
        tuples.append(f"({', '.join(placeholders)})")

    sql = (
        f"INSERT INTO {qualified_name(schema, table)} ({column_list(columns)}) "
        f"VALUES {', '.join(tuples)}"
    )
    if on_conflict_do_nothing:
        sql += " ON CONFLICT DO NOTHING"
    if returning:
        sql += f" RETURNING {column_list(returning)}"

    return await _run_write(db, deps, sql, params, schema=schema, table=table)


async def update_rows_impl(
    db: Database,
    deps: ToolDeps,
    *,
    schema: str,
    table: str,
    values: dict[str, Any],
    filters: list[ColumnFilter] | None = None,
    all_rows: bool = False,
    returning: list[str] | None = None,
) -> dict[str, Any]:
    if not values:
        raise IdentifierError("no column values were provided to update")

    filters = filters or []
    _require_scope(filters, all_rows, action="update")

    await require_relation(db, schema, table, deps=deps)
    await require_columns(db, schema, table, list(values.keys()), what="update")
    await require_columns(db, schema, table, [f.column for f in filters], what="update filter")
    if returning:
        await require_columns(db, schema, table, returning, what="returning")

    params: list[Any] = []
    assignments: list[str] = []
    for column, value in values.items():
        params.append(value)
        assignments.append(f"{quote_identifier(column)} = ${len(params)}")

    sql = f"UPDATE {qualified_name(schema, table)} SET {', '.join(assignments)}"

    where_sql, where_params = _build_where_offset(filters, len(params))
    if where_sql:
        sql += f" WHERE {where_sql}"
        params.extend(where_params)
    if returning:
        sql += f" RETURNING {column_list(returning)}"

    return await _run_write(db, deps, sql, params, schema=schema, table=table)


async def delete_rows_impl(
    db: Database,
    deps: ToolDeps,
    *,
    schema: str,
    table: str,
    filters: list[ColumnFilter] | None = None,
    all_rows: bool = False,
    returning: list[str] | None = None,
) -> dict[str, Any]:
    filters = filters or []
    _require_scope(filters, all_rows, action="delete")

    await require_relation(db, schema, table, deps=deps)
    await require_columns(db, schema, table, [f.column for f in filters], what="delete filter")
    if returning:
        await require_columns(db, schema, table, returning, what="returning")

    sql = f"DELETE FROM {qualified_name(schema, table)}"
    where_sql, params = _build_where(filters)
    if where_sql:
        sql += f" WHERE {where_sql}"
    if returning:
        sql += f" RETURNING {column_list(returning)}"

    return await _run_write(db, deps, sql, params, schema=schema, table=table)


def _require_scope(filters: list[ColumnFilter], all_rows: bool, *, action: str) -> None:
    """Refuse an unscoped UPDATE or DELETE unless it was asked for explicitly."""
    if filters:
        return
    if all_rows:
        return
    raise IdentifierError(
        f"refusing to {action} every row: no filters were given. Supply filters to "
        f"select the rows, or pass all_rows=true to {action} the entire table on purpose."
    )


def _build_where_offset(
    filters: list[ColumnFilter], offset: int
) -> tuple[str, list[Any]]:
    """Render filters with placeholder numbering continuing after ``offset``.

    UPDATE puts its SET values before the WHERE parameters, so the WHERE placeholders
    cannot start at ``$1``. Renumbering here keeps ``_build_where`` reusable rather than
    duplicating the operator allow-list.
    """
    where_sql, params = _build_where(filters)
    if not where_sql or offset == 0:
        return where_sql, params

    # Rewrite highest-numbered first, so replacing $1 cannot corrupt $10.
    for index in range(len(params), 0, -1):
        where_sql = where_sql.replace(f"${index}", f"${index + offset}")
    return where_sql, params


async def _run_write(
    db: Database,
    deps: ToolDeps,
    sql: str,
    params: list[Any],
    *,
    schema: str,
    table: str,
) -> dict[str, Any]:
    """Execute a generated write statement atomically and shape the response."""
    if deps.policy.read_only:
        raise ReadOnlyViolationError(
            "This database connection is configured as read-only. Data modifications (INSERT, UPDATE, DELETE) are not permitted."
        )
    async with db.write_transaction() as conn:
        prepared = await conn.prepare(sql)
        attributes = prepared.get_attributes()
        records = await prepared.fetch(*params)
        status = prepared.get_statusmsg()

    affected = parse_command_tag(status)

    if attributes:
        result = build_result(
            [(attr.name, attr.type.name) for attr in attributes],
            records,
            max_rows=deps.limits.max_rows,
            max_bytes=deps.limits.max_bytes,
            max_cell_chars=deps.limits.max_cell_chars,
        )
        payload = result.to_dict()
    else:
        payload = {}

    payload["schema"] = schema
    payload["table"] = table
    payload["affected_rows"] = affected if affected is not None else len(records)
    return payload


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    """Attach the write tools. Only called when the WRITE capability is enabled."""

    @mcp.tool(
        name="insert_rows",
        description=(
            "Insert one or more rows into a table. All rows must use the same columns. "
            "Runs in a single transaction."
        ),
        annotations=WRITE_TOOL,
    )
    async def insert_rows(
        ctx: Context[AppContext],
        schema: Annotated[str, Field(description="Schema name, case-sensitive.")],
        table: Annotated[str, Field(description="Table name, case-sensitive.")],
        rows: Annotated[
            list[dict[str, Any]],
            Field(
                description=(
                    "Rows as column-to-value objects. Every row must have the same keys."
                ),
                min_length=1,
            ),
        ],
        returning: Annotated[
            list[str] | None,
            Field(
                default=None,
                description="Columns to return for each inserted row, e.g. ['id'].",
            ),
        ] = None,
        on_conflict_do_nothing: Annotated[
            bool,
            Field(
                default=False,
                description="Skip rows that violate a unique constraint instead of failing.",
            ),
        ] = False,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "insert_rows"):
            return await insert_rows_impl(
                db_of(ctx),
                deps,
                schema=schema,
                table=table,
                rows=rows,
                returning=returning,
                on_conflict_do_nothing=on_conflict_do_nothing,
            )

    @mcp.tool(
        name="update_rows",
        description=(
            "Update columns on rows matching filters. Filters are required unless "
            "all_rows=true is passed explicitly. Runs in a single transaction."
        ),
        annotations=DESTRUCTIVE_TOOL,
    )
    async def update_rows(
        ctx: Context[AppContext],
        schema: Annotated[str, Field(description="Schema name, case-sensitive.")],
        table: Annotated[str, Field(description="Table name, case-sensitive.")],
        values: Annotated[
            dict[str, Any],
            Field(description="Columns to set, as a column-to-value object.", min_length=1),
        ],
        filters: Annotated[
            list[ColumnFilter] | None,
            Field(default=None, description="Which rows to update. Combined with AND."),
        ] = None,
        all_rows: Annotated[
            bool,
            Field(
                default=False,
                description=(
                    "Update every row in the table. Required when no filters are given; "
                    "use with care."
                ),
            ),
        ] = False,
        returning: Annotated[
            list[str] | None,
            Field(default=None, description="Columns to return for each updated row."),
        ] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "update_rows"):
            return await update_rows_impl(
                db_of(ctx),
                deps,
                schema=schema,
                table=table,
                values=values,
                filters=filters,
                all_rows=all_rows,
                returning=returning,
            )

    @mcp.tool(
        name="delete_rows",
        description=(
            "Delete rows matching filters. Filters are required unless all_rows=true is "
            "passed explicitly. Foreign keys with ON DELETE CASCADE may remove related "
            "rows: check list_foreign_keys first."
        ),
        annotations=DESTRUCTIVE_TOOL,
    )
    async def delete_rows(
        ctx: Context[AppContext],
        schema: Annotated[str, Field(description="Schema name, case-sensitive.")],
        table: Annotated[str, Field(description="Table name, case-sensitive.")],
        filters: Annotated[
            list[ColumnFilter] | None,
            Field(default=None, description="Which rows to delete. Combined with AND."),
        ] = None,
        all_rows: Annotated[
            bool,
            Field(
                default=False,
                description=(
                    "Delete every row in the table. Required when no filters are given; "
                    "use with care."
                ),
            ),
        ] = False,
        returning: Annotated[
            list[str] | None,
            Field(default=None, description="Columns to return for each deleted row."),
        ] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "delete_rows"):
            return await delete_rows_impl(
                db_of(ctx),
                deps,
                schema=schema,
                table=table,
                filters=filters,
                all_rows=all_rows,
                returning=returning,
            )

