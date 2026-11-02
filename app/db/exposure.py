"""Which schemas an HTTP API serves, and keeping new tables there private (L3).

On Supabase, PostgREST serves the schemas in ``pgrst.db_schemas`` (``public`` among
them) to the ``anon`` and ``authenticated`` roles, and default privileges grant those
roles SELECT, INSERT, UPDATE and DELETE on every new table there. Row level security is
off on a new table. So a table an agent creates in ``public`` is readable - and writable -
by anyone holding the project's public API key, until someone enables RLS. In the session
that prompted this, only an explicit ``has_table_privilege`` check revealed it.

So when a CREATE TABLE lands in an API-exposed schema, the server enables row level
security on it in the same transaction, before the table is ever committed, and says so.
With RLS on and no policies, the API roles see nothing; the table's owner is unaffected.
Views and RLS being switched off get a warning instead: there is no switch that makes them
safe without understanding what they are for.

Exposed schemas come from, in order: the connection's setting, ``pgrst.db_schemas`` set on
the ``authenticator`` role in the database, or - when Supabase's API roles exist but the
setting lives in PostgREST's environment instead - Supabase's default list.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import asyncpg

from app.catalog import writes as catalog_writes
from app.config.logging import get_logger
from app.db.pool import Database
from app.sql.identifiers import quote_identifier, relation_name
from app.sql.parse import ParsedStatement, StatementKind

log = get_logger(__name__)

# The self-hosted default (PGRST_DB_SCHEMAS); Supabase Cloud's is a subset of it.
SUPABASE_DEFAULT_EXPOSED: tuple[str, ...] = ("public", "storage", "graphql_public")
API_ROLES: tuple[str, ...] = ("anon", "authenticated")

_CACHE_SECONDS = 300.0

_DETECT_SQL = """
    SELECT
        ARRAY(
            SELECT rolname::text FROM pg_catalog.pg_roles
            WHERE rolname = ANY($1::text[]) ORDER BY rolname
        ) AS api_roles,
        (
            SELECT s.setconfig
            FROM pg_catalog.pg_db_role_setting s
            JOIN pg_catalog.pg_roles r ON r.oid = s.setrole
            WHERE r.rolname = 'authenticator'
              AND s.setdatabase IN (
                  0, (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
              )
            ORDER BY s.setdatabase DESC
            LIMIT 1
        ) AS authenticator_config
"""

_PRIVILEGES_SQL = """
    SELECT
        role,
        pg_catalog.has_table_privilege(role, rel, 'SELECT') AS can_select,
        pg_catalog.has_table_privilege(role, rel, 'INSERT') AS can_insert,
        pg_catalog.has_table_privilege(role, rel, 'UPDATE') AS can_update,
        pg_catalog.has_table_privilege(role, rel, 'DELETE') AS can_delete
    FROM unnest($2::text[]) AS role, pg_catalog.to_regclass($1) AS rel
"""


@dataclass(frozen=True)
class ApiExposure:
    schemas: tuple[str, ...]
    source: str
    """``configured``, ``pgrst.db_schemas``, ``supabase_default`` or ``none``."""
    api_roles: tuple[str, ...]

    def exposes(self, schema: str) -> bool:
        return schema in self.schemas

    def to_dict(self) -> dict[str, Any]:
        return {
            "exposed_schemas": list(self.schemas),
            "source": self.source,
            "api_roles": list(self.api_roles),
        }


async def detect(
    db: Database, conn: asyncpg.Connection, configured: tuple[str, ...]
) -> ApiExposure:
    """The API exposure of this database, cached per pool for a few minutes."""
    key = f"api_exposure:{','.join(configured)}"
    cached = db.facts.get(key)
    if cached is not None and time.monotonic() - cached[0] < _CACHE_SECONDS:
        return cached[1]  # type: ignore[return-value]

    try:
        row = await conn.fetchrow(_DETECT_SQL, list(API_ROLES))
    except asyncpg.PostgresError as exc:
        # A role that cannot read pg_db_role_setting still gets the role-based default.
        log.warning("api_exposure_detection_failed", sqlstate=getattr(exc, "sqlstate", None))
        row = None
    api_roles = tuple(row["api_roles"]) if row is not None else ()
    config = list(row["authenticator_config"] or ()) if row is not None else []

    if configured:
        exposure = ApiExposure(configured, "configured", api_roles)
    elif (from_pgrst := _pgrst_schemas(config)) is not None:
        exposure = ApiExposure(from_pgrst, "pgrst.db_schemas", api_roles)
    elif api_roles:
        exposure = ApiExposure(SUPABASE_DEFAULT_EXPOSED, "supabase_default", api_roles)
    else:
        exposure = ApiExposure((), "none", api_roles)

    db.facts[key] = (time.monotonic(), exposure)
    return exposure


def _pgrst_schemas(config: list[str]) -> tuple[str, ...] | None:
    for entry in config:
        name, _, value = str(entry).partition("=")
        if name.strip() == "pgrst.db_schemas":
            return tuple(s.strip().strip('"') for s in value.split(",") if s.strip())
    return None


def needs_exposure_check(statement: ParsedStatement) -> bool:
    """Only statements that create or open up a relation; everything else skips the
    detection query entirely."""
    if statement.kind is StatementKind.CREATE and statement.object_kind in ("TABLE", "VIEW"):
        return statement.target is not None
    return statement.kind is StatementKind.ALTER and "disable_rls" in statement.alter_actions


async def relation_before(conn: asyncpg.Connection, statement: ParsedStatement) -> int | None:
    """The OID a CREATE's target already has, if any. Taken before the statement runs.

    ``CREATE TABLE IF NOT EXISTS`` on an existing table must not have row level security
    switched on behind its owner's back; that would silently cut off a live API.
    """
    if (
        statement.kind is not StatementKind.CREATE
        or not needs_exposure_check(statement)
        or statement.target is None
    ):
        return None
    target = statement.target
    oid = await conn.fetchval(
        "SELECT pg_catalog.to_regclass($1)::oid::bigint", relation_name(target.schema, target.name)
    )
    return int(oid) if oid is not None else None


async def secure_after_write(
    db: Database,
    conn: asyncpg.Connection,
    statement: ParsedStatement,
    *,
    configured: tuple[str, ...],
    existed_before: int | None = None,
) -> list[dict[str, Any]]:
    """Run inside the statement's own transaction, right after it.

    ``existed_before`` is what ``relation_before`` returned. Returns notices for the
    response; an empty list when nothing is exposed.
    """
    if not needs_exposure_check(statement) or statement.target is None:
        return []
    relation = relation_name(statement.target.schema, statement.target.name)
    resolved = await conn.fetchrow(
        *catalog_writes.args(catalog_writes.resolve_relation(relation=relation))
    )
    if resolved is None:
        return []
    if statement.kind is StatementKind.CREATE and resolved["oid"] == existed_before:
        return []  # IF NOT EXISTS on a relation that was already there: not ours
    schema, name, kind = resolved["schema"], resolved["name"], resolved["kind"]
    if schema.startswith("pg_temp"):
        return []

    exposure = await detect(db, conn, configured)
    if not exposure.exposes(schema):
        return []

    qualified = f"{quote_identifier(schema)}.{quote_identifier(name)}"
    privileges = await _api_privileges(conn, qualified, exposure.api_roles)
    where = f"{schema} is served by the HTTP API ({exposure.source})"

    if statement.kind is StatementKind.CREATE and kind in ("r", "p"):
        if not resolved["rls_enabled"]:
            # Fixed template; both names come from pg_class, quoted.
            await conn.fetch(f"ALTER TABLE {qualified} ENABLE ROW LEVEL SECURITY")
        return [
            {
                "relation": f"{schema}.{name}",
                "action": "row_level_security_enabled",
                "why": (
                    f"{where}, and new tables there are granted to the API roles by "
                    "default privileges. Row level security was enabled before the table "
                    "was committed, so those roles see no rows until a policy allows it."
                ),
                "api_role_privileges": privileges,
            }
        ]

    readable = [p["role"] for p in privileges if p["select"]]
    if not readable:
        return []
    if statement.kind is StatementKind.CREATE:
        what = "materialized view" if kind == "m" else "view"
        return [
            {
                "relation": f"{schema}.{name}",
                "action": "warning",
                "why": (
                    f"{where} and {', '.join(readable)} can read this {what}. A {what} "
                    "returns rows with its owner's privileges, so row level security on "
                    "the tables it reads does not protect them. Create it in a schema the "
                    "API does not serve, or use a view WITH (security_invoker = true)."
                ),
                "api_role_privileges": privileges,
            }
        ]
    return [
        {
            "relation": f"{schema}.{name}",
            "action": "warning",
            "why": (
                f"{where}: with row level security disabled, {', '.join(readable)} can "
                "read every row of this table through the API."
            ),
            "api_role_privileges": privileges,
        }
    ]


async def _api_privileges(
    conn: asyncpg.Connection, qualified: str, roles: tuple[str, ...]
) -> list[dict[str, Any]]:
    if not roles:
        return []
    rows = await conn.fetch(_PRIVILEGES_SQL, qualified, list(roles))
    return [
        {
            "role": row["role"],
            "select": row["can_select"],
            "insert": row["can_insert"],
            "update": row["can_update"],
            "delete": row["can_delete"],
        }
        for row in rows
    ]

