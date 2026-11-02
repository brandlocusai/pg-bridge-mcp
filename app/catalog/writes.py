"""Catalog queries that describe what a write will set off (L3).

A dry run can say how many rows a statement touches, but not what else happens because of
it: a trigger that fans an INSERT out into notifications, or a foreign key that cascades a
DELETE into another table. Those are read from the catalog here, so dry-run, delete and
restore output can name them before anything is committed.

Every query takes the relation as a quoted, possibly schema-qualified name and resolves it
with ``to_regclass``, so an unqualified name follows the session's ``search_path`` exactly
as the statement itself will, and a missing relation yields no rows rather than an error.
"""

from __future__ import annotations

from typing import Any

SqlAndParams = tuple[str, list[Any]]


def args(query: SqlAndParams) -> list[Any]:
    """``conn.fetch(*args(q))``: the SQL followed by its parameters, spread."""
    sql, params = query
    return [sql, *params]

# pg_trigger.tgtype bits (src/include/catalog/pg_trigger.h).
TRIGGER_INSERT = 4
TRIGGER_DELETE = 8
TRIGGER_UPDATE = 16

EVENT_MASKS: dict[str, int] = {
    "insert": TRIGGER_INSERT,
    "update": TRIGGER_UPDATE,
    "delete": TRIGGER_DELETE,
    "merge": TRIGGER_INSERT | TRIGGER_UPDATE | TRIGGER_DELETE,
}


def firing_triggers(*, relation: str, event_mask: int) -> SqlAndParams:
    """User triggers on ``relation`` that will fire for the given events.

    Disabled triggers ('D') and replica-only ones ('R', which fire only when
    ``session_replication_role = replica``) are left out: they will not run for this
    server's statements. Internal triggers (foreign-key enforcement) are left out too;
    ``cascading_foreign_keys`` reports what those do in terms an agent can act on.
    """
    sql = """
        SELECT
            tg.tgname                                           AS name,
            CASE
                WHEN (tg.tgtype::int & 2) <> 0 THEN 'BEFORE'
                WHEN (tg.tgtype::int & 64) <> 0 THEN 'INSTEAD OF'
                ELSE 'AFTER'
            END                                                 AS timing,
            CASE WHEN (tg.tgtype::int & 1) <> 0 THEN 'ROW' ELSE 'STATEMENT' END AS level,
            array_remove(ARRAY[
                CASE WHEN (tg.tgtype::int & 4)  <> 0 THEN 'INSERT' END,
                CASE WHEN (tg.tgtype::int & 16) <> 0 THEN 'UPDATE' END,
                CASE WHEN (tg.tgtype::int & 8)  <> 0 THEN 'DELETE' END
            ], NULL)                                            AS events,
            pn.nspname || '.' || p.proname                      AS function
        FROM pg_catalog.pg_trigger tg
        JOIN pg_catalog.pg_proc p       ON p.oid = tg.tgfoid
        JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace
        WHERE tg.tgrelid = pg_catalog.to_regclass($1)
          AND NOT tg.tgisinternal
          AND tg.tgenabled IN ('O', 'A')
          AND (tg.tgtype::int & $2) <> 0
        ORDER BY tg.tgname
    """
    return sql, [relation, event_mask]


def cascading_foreign_keys(*, relation: str) -> SqlAndParams:
    """Foreign keys in other tables that point at ``relation``, with their ON DELETE.

    Column lists come back in key order so a caller can build a matching row predicate.
    Partition clones of a constraint (``conparentid <> 0``) are skipped; the parent
    constraint describes the behaviour once.
    """
    sql = """
        SELECT
            con.conname                                         AS constraint,
            n.nspname                                           AS child_schema,
            c.relname                                           AS child_table,
            CASE con.confdeltype
                WHEN 'c' THEN 'CASCADE'
                WHEN 'n' THEN 'SET NULL'
                WHEN 'd' THEN 'SET DEFAULT'
                WHEN 'r' THEN 'RESTRICT'
                ELSE 'NO ACTION'
            END                                                 AS on_delete,
            ARRAY(
                SELECT a.attname::text
                FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a
                  ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                ORDER BY k.ord
            )                                                   AS child_columns,
            ARRAY(
                SELECT a.attname::text
                FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a
                  ON a.attrelid = con.confrelid AND a.attnum = k.attnum
                ORDER BY k.ord
            )                                                   AS parent_columns
        FROM pg_catalog.pg_constraint con
        JOIN pg_catalog.pg_class c      ON c.oid = con.conrelid
        JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
        WHERE con.contype = 'f'
          AND con.conparentid = 0
          AND con.confrelid = pg_catalog.to_regclass($1)
        ORDER BY n.nspname, c.relname, con.conname
    """
    return sql, [relation]


def column_shapes(*, relation: str) -> SqlAndParams:
    """Live columns with the two properties an INSERT ... SELECT restore must respect.

    Generated columns cannot be inserted into at all; identity columns declared
    ``GENERATED ALWAYS`` need ``OVERRIDING SYSTEM VALUE`` to keep their original values.
    """
    sql = """
        SELECT
            a.attname::text                     AS name,
            a.attidentity = 'a'                 AS identity_always,
            a.attgenerated <> ''                AS generated
        FROM pg_catalog.pg_attribute a
        WHERE a.attrelid = pg_catalog.to_regclass($1)
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY a.attnum
    """
    return sql, [relation]


def resolve_relation(*, relation: str) -> SqlAndParams:
    """Schema, name and kind of a relation as PostgreSQL resolves it now."""
    sql = """
        SELECT c.oid::bigint AS oid, n.nspname AS schema, c.relname AS name,
               c.relkind::text AS kind, c.relrowsecurity AS rls_enabled
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE c.oid = pg_catalog.to_regclass($1)
    """
    return sql, [relation]
