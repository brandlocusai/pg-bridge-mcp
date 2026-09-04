"""Helpers shared by the tool modules (L5).

Keeps the tool adapters to a couple of lines each. Nothing here imports
``app.mcpsrv.server``, so the tool modules stay free of the cycle that an import-time
``@mcp.tool`` decorator would create.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from app.catalog import tables as catalog_tables
from app.context import AppContext, ToolDeps, resolve_database
from app.db.pool import Database
from app.db.results import coerce_value
from app.exceptions import IdentifierError, SchemaNotAllowedError
from app.sql.identifiers import validate_identifier
from app.sql.policy import SYSTEM_SCHEMAS

# Cap on rows returned by catalog listings. Introspection output is bounded by the shape
# of the database rather than by user data, but a schema with 50,000 tables would still
# overwhelm a model's context.
CATALOG_ROW_LIMIT = 2_000


def app_of(ctx: Any) -> AppContext:
    """Pull the lifespan value out of a tool's context.

    One accessor, so if the SDK moves ``lifespan_context`` again this changes in a single
    place rather than in 27 tool bodies.
    """
    return ctx.request_context.lifespan_context  # type: ignore[no-any-return]


def db_of(ctx: Any) -> Database:
    return resolve_database(app_of(ctx))


async def fetch_dicts(
    db: Database,
    sql: str,
    params: Sequence[Any] = (),
    *,
    max_cell_chars: int = 4_096,
    limit: int = CATALOG_ROW_LIMIT,
) -> list[dict[str, Any]]:
    """Run a catalog query and return JSON-safe dictionaries.

    Catalog results are returned as objects rather than the ``columns``/``rows`` arrays
    used for user queries: these have fixed, known, non-duplicated column names, and an
    object is far easier for a model to read than positional arrays.
    """
    async with db.read_transaction() as conn:
        records = await conn.fetch(sql, *params)

    out: list[dict[str, Any]] = []
    for record in records[:limit]:
        out.append(
            {key: coerce_value(value, max_chars=max_cell_chars) for key, value in record.items()}
        )
    return out


async def fetch_one(
    db: Database,
    sql: str,
    params: Sequence[Any] = (),
    *,
    max_cell_chars: int = 4_096,
) -> dict[str, Any] | None:
    async with db.read_transaction() as conn:
        record = await conn.fetchrow(sql, *params)
    if record is None:
        return None
    return {key: coerce_value(value, max_chars=max_cell_chars) for key, value in record.items()}


def check_schema_allowed(schema: str, deps: ToolDeps) -> str:
    """Validate a schema argument against policy before it reaches a query.

    Enforced in the introspection tools as well as the raw SQL path so that
    ``ALLOWED_SCHEMAS`` does not merely block reads — it also stops ``list_tables`` from
    *advertising* tables the server would then refuse to read. Advertising what you will
    not serve is its own kind of bug.
    """
    validate_identifier(schema, what="schema")

    if schema.lower() in SYSTEM_SCHEMAS:
        raise SchemaNotAllowedError(
            f"{schema} is a PostgreSQL system schema and is not exposed by these tools."
        )

    allowed = deps.allowed_schemas
    if allowed and schema not in allowed:
        raise SchemaNotAllowedError(
            f"schema {schema!r} is not in the allowed list ({', '.join(allowed)})."
        )
    return schema


async def require_relation(
    db: Database, schema: str, table: str, *, deps: ToolDeps
) -> str:
    """Confirm a relation exists, returning its ``relkind``.

    Called before any generated SQL is built. Checking first means a wrong table name
    produces "no such table, here is how to list them" instead of a PostgreSQL syntax or
    permission error from a partially-constructed statement.
    """
    check_schema_allowed(schema, deps)
    validate_identifier(table, what="table")

    sql, params = catalog_tables.relation_exists(schema=schema, table=table)
    row = await fetch_one(db, sql, params)
    if row is None:
        raise IdentifierError(
            f"relation {schema}.{table} does not exist. Use list_tables to see what is "
            "available (names are case-sensitive)."
        )
    return str(row["relkind"])


async def require_columns(
    db: Database, schema: str, table: str, names: Sequence[str], *, what: str
) -> None:
    """Confirm every named column exists on the relation.

    The CRUD tools interpolate column names into SQL (PostgreSQL cannot parameterize an
    identifier), so this is the check that makes that interpolation safe in practice:
    a name that is not already a real column of this table never reaches the statement.
    Quoting in ``app/sql/identifiers.py`` is the second, independent layer.
    """
    if not names:
        return

    sql, params = catalog_tables.column_names(schema=schema, table=table)
    rows = await fetch_dicts(db, sql, params)
    existing = {str(row["name"]) for row in rows}

    unknown = [name for name in names if name not in existing]
    if unknown:
        raise IdentifierError(
            f"{what}: column(s) {', '.join(repr(u) for u in unknown)} do not exist on "
            f"{schema}.{table}. Available columns: {', '.join(sorted(existing))}."
        )


def normalize_schema(schema: str | None, deps: ToolDeps) -> str | None:
    """Resolve an optional schema argument.

    When the caller gives none but exactly one schema is allowed, use it — an agent
    working against a single-schema deployment should not have to name it every time.
    """
    if schema is not None:
        return check_schema_allowed(schema, deps)
    allowed = deps.allowed_schemas
    if len(allowed) == 1:
        return allowed[0]
    return None
