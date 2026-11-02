"""Managed backups: private copies of rows an agent is about to change (L3).

The session that prompted this had to delete ~13,700 rows and ~46,000 dependants with a
backup first. Without a safe place to put one it created ``public._backup_*`` tables -
which, on Supabase, default privileges immediately granted to the public API roles - and
needed REVOKE and ALTER, which it is rightly not allowed, to lock them down.

So the server keeps backups itself, in a schema it creates and locks down
(``MANAGED_BACKUP_SCHEMA``, default ``mcp_backups``):

* the schema and every table in it have all privileges revoked from PUBLIC and from the
  API roles (``anon``, ``authenticated``, ``service_role``) when they exist, and every
  table has row level security on - so even a schema an administrator later exposes
  serves nothing;
* the schema is never in an allow-list: agents reach backups only through these tools;
* a registry table records what each backup holds and where it came from, so it can be
  restored by name.

The privileged statements here (CREATE SCHEMA, REVOKE, ALTER ... ENABLE ROW LEVEL
SECURITY) are fixed templates whose only variable parts are the configured schema name
and names the server generates, all quoted. No agent text reaches them. The data-moving
statements (copy, delete, restore) are also checked by the SQL guard under the caller's
policy, as defence in depth behind the catalog-validated identifiers.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import asyncpg

from app.catalog import writes as catalog_writes
from app.db.results import parse_command_tag
from app.exceptions import InvalidArgumentError
from app.sql.identifiers import column_list, qualified_name, quote_identifier

REGISTRY = "backup_registry"
LOCKED_OUT_ROLES: tuple[str, ...] = ("anon", "authenticated", "service_role")
MAX_CASCADE_DEPTH = 3

# A guard for generated SQL, supplied by the caller: validate_statement under the
# caller's policy with the backup schema allowed. Kept as a callable so this module does
# not decide policy.
Guard = Callable[[str], None]


@dataclass(frozen=True)
class Relation:
    schema: str
    table: str

    @property
    def qualified(self) -> str:
        return qualified_name(self.schema, self.table)

    def __str__(self) -> str:
        return f"{self.schema}.{self.table}"


@dataclass(frozen=True)
class CascadeEdge:
    """A table whose rows a DELETE on ``parent`` removes through ON DELETE CASCADE."""

    child: Relation
    child_columns: tuple[str, ...]
    parent: Relation
    parent_columns: tuple[str, ...]
    depth: int
    constraint: str


@dataclass
class BackupTable:
    name: str
    source: Relation
    depth: int
    rows: int = 0
    edge: CascadeEdge | None = None

    def qualified(self, schema: str) -> str:
        return qualified_name(schema, self.name)


@dataclass
class BackupSet:
    """One backup: the rows' own table, plus one per cascade dependant."""

    schema: str
    tables: list[BackupTable] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.tables[0].name

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "schema": self.schema,
            "tables": [
                {
                    "name": t.name,
                    "source": str(t.source),
                    "rows": t.rows,
                    **({"via": t.edge.constraint} if t.edge else {}),
                }
                for t in self.tables
            ],
            "rows": sum(t.rows for t in self.tables),
        }


# --- the managed schema ------------------------------------------------------------------


async def ensure_backup_schema(conn: asyncpg.Connection, schema: str) -> tuple[str, ...]:
    """Create and lock down the backup schema and its registry. Idempotent.

    Returns the API roles that exist here, which every new backup table is also locked
    against. Serialized with an advisory lock so two first backups cannot race on
    CREATE SCHEMA.
    """
    await conn.fetchval(
        "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext($1))",
        f"postgres-mcp:{schema}",
    )
    q_schema = quote_identifier(schema)
    await conn.fetch(f"CREATE SCHEMA IF NOT EXISTS {q_schema}")
    await conn.fetch(
        f"""
        CREATE TABLE IF NOT EXISTS {qualified_name(schema, REGISTRY)} (
            name          text PRIMARY KEY,
            parent        text,
            depth         integer NOT NULL DEFAULT 0,
            source_schema text,
            source_table  text,
            row_count     bigint NOT NULL DEFAULT 0,
            origin        text NOT NULL,
            created_at    timestamptz NOT NULL DEFAULT now(),
            created_by    text,
            description   jsonb NOT NULL DEFAULT '{{}}'::jsonb
        )
        """
    )
    roles = tuple(
        await conn.fetchval(
            "SELECT ARRAY(SELECT rolname::text FROM pg_catalog.pg_roles "
            "WHERE rolname = ANY($1::text[]) ORDER BY rolname)",
            list(LOCKED_OUT_ROLES),
        )
    )
    await conn.fetch(f"REVOKE ALL ON SCHEMA {q_schema} FROM {_grantees(roles)}")
    await _lock_down_table(conn, qualified_name(schema, REGISTRY), roles)
    await conn.fetch(
        f"COMMENT ON SCHEMA {q_schema} IS 'Backups managed by postgres-mcp. Not exposed to "
        "API roles; every table has row level security enabled. Restore with the "
        "restore_backup tool or the statements in backup_registry.'"
    )
    return roles


async def _lock_down_table(
    conn: asyncpg.Connection, qualified: str, roles: tuple[str, ...]
) -> None:
    await conn.fetch(f"REVOKE ALL ON TABLE {qualified} FROM {_grantees(roles)}")
    await conn.fetch(f"ALTER TABLE {qualified} ENABLE ROW LEVEL SECURITY")


def _grantees(roles: tuple[str, ...]) -> str:
    return ", ".join(["PUBLIC", *(quote_identifier(r) for r in roles)])


def backup_name(table: str, *, now: datetime | None = None) -> str:
    """``<table>_<UTC timestamp>_<random>``, within PostgreSQL's 63-byte limit."""
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%d_%H%M%S")
    slug = re.sub(r"[^a-z0-9_]+", "_", table.lower()).strip("_")[:36] or "rows"
    return f"{slug}_{stamp}_{secrets.token_hex(3)}"


async def create_backup_table(
    conn: asyncpg.Connection,
    schema: str,
    *,
    source: Relation | None,
    roles: tuple[str, ...],
    origin: str,
    created_by: str | None,
    description: dict[str, Any],
    parent: str | None = None,
    depth: int = 0,
    as_query: str | None = None,
    label: str | None = None,
) -> BackupTable:
    """An empty, locked-down copy of ``source``'s columns, registered.

    ``LIKE`` copies column names, types and NOT NULL, and nothing else: generated and
    identity columns become plain ones, so a copy keeps the values they had. With
    ``as_query`` (a SELECT the guard has already accepted) the table is created from the
    query instead and filled in the same statement; ``source`` is then where restore_backup
    will put the rows, or ``None`` if it cannot.
    """
    name = backup_name(label or (source.table if source else "query"))
    target = qualified_name(schema, name)
    rows = 0
    if as_query is None:
        assert source is not None
        await conn.fetch(f"CREATE TABLE {target} (LIKE {source.qualified})")
    else:
        # The query is only ever appended - nothing follows it - and it is a single
        # read-only statement the guard accepted; prepare() refuses a second one.
        status = await run_status(conn, f"CREATE TABLE {target} AS {as_query}")
        rows = parse_command_tag(status) or 0
    await _lock_down_table(conn, target, roles)
    await conn.fetch(
        f"INSERT INTO {qualified_name(schema, REGISTRY)} "
        "(name, parent, depth, source_schema, source_table, row_count, origin, created_by, "
        "description) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)",
        name,
        parent,
        depth,
        source.schema if source else None,
        source.table if source else None,
        rows,
        origin,
        created_by,
        _json(description),
    )
    return BackupTable(name=name, source=source or Relation("", ""), depth=depth, rows=rows)


async def record_rows(conn: asyncpg.Connection, schema: str, backup: BackupTable) -> None:
    await conn.fetch(
        f"UPDATE {qualified_name(schema, REGISTRY)} SET row_count = $2 WHERE name = $1",
        backup.name,
        backup.rows,
    )


# --- copying rows ----------------------------------------------------------------------


async def copy_where(
    conn: asyncpg.Connection,
    schema: str,
    backup: BackupTable,
    *,
    where_sql: str,
    params: list[Any],
    guard: Guard,
    call_timeout: float,
) -> int:
    """Copy the rows of ``backup.source`` matching a WHERE built by ``_build_where``."""
    sql = f"INSERT INTO {backup.qualified(schema)} SELECT * FROM {backup.source.qualified}"
    if where_sql:
        sql += f" WHERE {where_sql}"
    guard(sql)
    copied = parse_command_tag(await run_status(conn, sql, *params, call_timeout=call_timeout)) or 0
    backup.rows += copied
    return copied


async def copy_rows(
    conn: asyncpg.Connection,
    schema: str,
    backup_set: BackupSet,
    *,
    ctids: list[Any],
    guard: Guard,
    call_timeout: float,
) -> None:
    """Copy the locked rows ``ctids`` of the root table, and every cascade dependant.

    Dependants are copied before the DELETE removes them, selected by the same keys the
    cascade will follow: a child row is copied when its foreign key matches a parent row
    that is about to go, recursively.
    """
    root = backup_set.tables[0]
    root_sql = (
        f"INSERT INTO {root.qualified(backup_set.schema)} "
        f"SELECT * FROM {root.source.qualified} WHERE ctid = ANY($1::tid[])"
    )
    guard(root_sql)
    status = await run_status(conn, root_sql, ctids, call_timeout=call_timeout)
    root.rows += parse_command_tag(status) or 0

    edges = {t.source: t.edge for t in backup_set.tables if t.edge is not None}
    for table in backup_set.tables[1:]:
        assert table.edge is not None
        sql = (
            f"INSERT INTO {table.qualified(backup_set.schema)} "
            f"SELECT c.* FROM {table.source.qualified} AS c "
            f"WHERE {_doomed(table.edge, edges, alias='c', root=root.source, level=1)}"
        )
        guard(sql)
        status = await run_status(conn, sql, ctids, call_timeout=call_timeout)
        table.rows += parse_command_tag(status) or 0


def _doomed(
    edge: CascadeEdge,
    edges: Mapping[Relation, CascadeEdge | None],
    *,
    alias: str,
    root: Relation,
    level: int,
) -> str:
    """A predicate true for rows of ``edge.child`` that the cascade will delete.

    Each level gets its own alias (p1, p2, ...) so the nesting reads unambiguously.
    """
    columns = ", ".join(f"{alias}.{quote_identifier(c)}" for c in edge.child_columns)
    parent = edge.parent
    inner = f"p{level}"
    if parent == root:
        parent_rows = f"{inner}.ctid = ANY($1::tid[])"
    else:
        parent_edge = edges[parent]
        assert parent_edge is not None
        parent_rows = _doomed(parent_edge, edges, alias=inner, root=root, level=level + 1)
    keys = ", ".join(f"{inner}.{quote_identifier(c)}" for c in edge.parent_columns)
    return (
        f"({columns}) IN (SELECT {keys} FROM {parent.qualified} AS {inner} "
        f"WHERE {parent_rows})"
    )


async def cascade_tree(
    conn: asyncpg.Connection, root: Relation
) -> tuple[list[CascadeEdge], list[dict[str, Any]]]:
    """Tables a DELETE on ``root`` cascades into, breadth first.

    Returns ``(edges, not_backed_up)``. Refuses graphs this cannot back up exactly: a
    table reached twice (a self-reference, a cycle, or two paths to one table), or one
    deeper than ``MAX_CASCADE_DEPTH``. SET NULL / SET DEFAULT dependants are reported in
    ``not_backed_up``: their rows survive, with a changed reference a restore would not
    put back.
    """
    edges: list[CascadeEdge] = []
    not_backed_up: list[dict[str, Any]] = []
    seen = {root}
    frontier = [(root, 1)]
    while frontier:
        parent, depth = frontier.pop(0)
        rows = await conn.fetch(
            *catalog_writes.args(catalog_writes.cascading_foreign_keys(relation=parent.qualified))
        )
        for row in rows:
            child = Relation(row["child_schema"], row["child_table"])
            action = row["on_delete"]
            if action in ("SET NULL", "SET DEFAULT"):
                not_backed_up.append(
                    {
                        "table": str(child),
                        "constraint": row["constraint"],
                        "on_delete": action,
                        "effect": "rows survive with their reference changed; a restore "
                        "does not change them back",
                    }
                )
                continue
            if action != "CASCADE":
                continue  # RESTRICT / NO ACTION: the delete fails instead; nothing to copy
            if child in seen:
                raise InvalidArgumentError(
                    f"deleting from {root} cascades into {child} by more than one path "
                    f"(via {row['constraint']}), which a backup cannot copy exactly. Back "
                    "the rows up with backup_query, then delete with execute_transaction."
                )
            if depth > MAX_CASCADE_DEPTH:
                raise InvalidArgumentError(
                    f"deleting from {root} cascades more than {MAX_CASCADE_DEPTH} levels "
                    f"deep (into {child}). Back the rows up with backup_query, then delete "
                    "with execute_transaction."
                )
            seen.add(child)
            edges.append(
                CascadeEdge(
                    child=child,
                    child_columns=tuple(row["child_columns"]),
                    parent=parent,
                    parent_columns=tuple(row["parent_columns"]),
                    depth=depth,
                    constraint=row["constraint"],
                )
            )
            frontier.append((child, depth + 1))
    return edges, not_backed_up


# --- restoring -------------------------------------------------------------------------


@dataclass(frozen=True)
class RestoreStep:
    backup: str
    target: Relation
    columns: tuple[str, ...]
    overriding: bool
    depth: int

    def sql(self, schema: str, *, skip_conflicts: bool, for_guard: bool = False) -> str:
        """The INSERT that puts the rows back.

        ``for_guard`` omits OVERRIDING SYSTEM VALUE, which sqlglot cannot parse; it
        changes no fact the guard checks (statement kind, tables, functions).
        """
        cols = column_list(self.columns)
        sql = f"INSERT INTO {self.target.qualified} ({cols})"
        if self.overriding and not for_guard:
            sql += " OVERRIDING SYSTEM VALUE"
        sql += f" SELECT {cols} FROM {qualified_name(schema, self.backup)}"
        if skip_conflicts:
            sql += " ON CONFLICT DO NOTHING"
        return sql


async def registry_entries(
    conn: asyncpg.Connection, schema: str, name: str
) -> list[dict[str, Any]]:
    """The named backup and its cascade dependants, parents first."""
    exists = await conn.fetchval(
        "SELECT pg_catalog.to_regclass($1) IS NOT NULL", qualified_name(schema, REGISTRY)
    )
    if not exists:
        return []
    rows = await conn.fetch(
        f"SELECT name, parent, depth, source_schema, source_table, row_count, origin, "
        f"created_at, created_by, description FROM {qualified_name(schema, REGISTRY)} "
        "WHERE name = $1 OR parent = $1 ORDER BY depth, name",
        name,
    )
    return [dict(r) for r in rows]


async def plan_restore(
    conn: asyncpg.Connection, schema: str, entries: list[dict[str, Any]]
) -> list[RestoreStep]:
    """How to put each table back: the columns both sides share, minus generated ones."""
    steps: list[RestoreStep] = []
    for entry in entries:
        if not entry["source_table"]:
            raise InvalidArgumentError(
                f"backup {entry['name']} was taken from a query with no restore target, "
                "so restore_backup cannot tell where its rows belong. Copy them back with "
                "execute_transaction, or take the backup again with restore_into_schema "
                "and restore_into_table."
            )
        target = Relation(entry["source_schema"], entry["source_table"])
        live = await conn.fetch(
            *catalog_writes.args(catalog_writes.column_shapes(relation=target.qualified))
        )
        if not live:
            raise InvalidArgumentError(
                f"backup {entry['name']} came from {target}, which no longer exists. "
                "Recreate it first, or copy the rows by hand."
            )
        saved = await conn.fetch(
            *catalog_writes.args(
                catalog_writes.column_shapes(relation=qualified_name(schema, entry["name"]))
            )
        )
        if not saved:
            raise InvalidArgumentError(f"backup table {schema}.{entry['name']} is missing.")
        saved_names = {r["name"] for r in saved}
        columns = tuple(
            r["name"] for r in live if not r["generated"] and r["name"] in saved_names
        )
        overriding = any(r["identity_always"] and r["name"] in columns for r in live)
        steps.append(
            RestoreStep(entry["name"], target, columns, overriding, int(entry["depth"]))
        )
    return steps


async def list_backups(conn: asyncpg.Connection, schema: str, limit: int) -> list[dict[str, Any]]:
    exists = await conn.fetchval(
        "SELECT pg_catalog.to_regclass($1) IS NOT NULL", qualified_name(schema, REGISTRY)
    )
    if not exists:
        return []
    rows = await conn.fetch(
        f"""
        SELECT r.name, r.source_schema || '.' || r.source_table AS restores_into,
               r.row_count,
               r.origin, r.created_at, r.created_by, r.description,
               pg_catalog.to_regclass(pg_catalog.quote_ident($2) || '.' ||
                                      pg_catalog.quote_ident(r.name)) IS NOT NULL AS present,
               COALESCE((
                   SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                       'name', d.name,
                       'source', d.source_schema || '.' || d.source_table,
                       'rows', d.row_count) ORDER BY d.depth, d.name)
                   FROM {qualified_name(schema, REGISTRY)} d WHERE d.parent = r.name
               ), '[]'::jsonb) AS dependants
        FROM {qualified_name(schema, REGISTRY)} r
        WHERE r.parent IS NULL
        ORDER BY r.created_at DESC
        LIMIT $1
        """,
        limit,
        schema,
    )
    return [dict(r) for r in rows]


# --- helpers ---------------------------------------------------------------------------


async def run_status(
    conn: asyncpg.Connection, sql: str, *args: Any, call_timeout: float | None = None
) -> str:
    """Run one statement on the extended protocol and return its command tag."""
    prepared = await conn.prepare(sql, timeout=call_timeout)
    await prepared.fetch(*args, timeout=call_timeout)
    return str(prepared.get_statusmsg())


def _json(value: dict[str, Any]) -> str:
    return json.dumps(value, default=str)
