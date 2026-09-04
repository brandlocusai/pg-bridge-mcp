"""Catalog queries for indexes, constraints and foreign keys (L3).

Constraint and index definitions are rendered with ``pg_get_constraintdef`` and
``pg_get_indexdef`` rather than reassembled from catalog columns. Reassembly gets partial
indexes, expression indexes, operator classes, ``INCLUDE`` columns and ``NULLS NOT
DISTINCT`` subtly wrong; the built-in functions produce exactly what PostgreSQL would
emit, which is also what an agent needs in order to write a matching query.
"""

from __future__ import annotations

from typing import Any

SqlAndParams = tuple[str, list[Any]]


def list_indexes(*, schema: str, table: str | None) -> SqlAndParams:
    where = ["n.nspname = $1"]
    params: list[Any] = [schema]

    if table is not None:
        params.append(table)
        where.append(f"t.relname = ${len(params)}")

    sql = f"""
        SELECT
            n.nspname                                   AS schema,
            t.relname                                   AS table,
            i.relname                                   AS name,
            pg_catalog.pg_get_indexdef(x.indexrelid)    AS definition,
            x.indisunique                               AS is_unique,
            x.indisprimary                              AS is_primary,
            x.indisvalid                                AS is_valid,
            am.amname                                   AS method,
            pg_catalog.pg_relation_size(x.indexrelid)   AS size_bytes,
            pg_catalog.pg_size_pretty(
                pg_catalog.pg_relation_size(x.indexrelid)) AS size,
            ARRAY(
                SELECT pg_catalog.pg_get_indexdef(x.indexrelid, k + 1, true)
                FROM generate_subscripts(x.indkey, 1) AS k
                ORDER BY k
            )                                           AS columns,
            pg_catalog.pg_get_expr(x.indpred, x.indrelid) AS predicate
        FROM pg_catalog.pg_index x
        JOIN pg_catalog.pg_class i      ON i.oid = x.indexrelid
        JOIN pg_catalog.pg_class t      ON t.oid = x.indrelid
        JOIN pg_catalog.pg_namespace n  ON n.oid = t.relnamespace
        JOIN pg_catalog.pg_am am        ON am.oid = i.relam
        WHERE {" AND ".join(where)}
        ORDER BY t.relname, i.relname
    """
    return sql, params


def list_constraints(*, schema: str, table: str | None) -> SqlAndParams:
    """All constraints on a relation, with their PostgreSQL-rendered definitions."""
    where = ["n.nspname = $1", "c.relkind IN ('r', 'p')"]
    params: list[Any] = [schema]

    if table is not None:
        params.append(table)
        where.append(f"c.relname = ${len(params)}")

    sql = f"""
        SELECT
            n.nspname                                       AS schema,
            c.relname                                       AS table,
            con.conname                                     AS name,
            CASE con.contype
                WHEN 'p' THEN 'primary_key'
                WHEN 'f' THEN 'foreign_key'
                WHEN 'u' THEN 'unique'
                WHEN 'c' THEN 'check'
                WHEN 'x' THEN 'exclusion'
                WHEN 't' THEN 'trigger'
                ELSE con.contype::text
            END                                             AS type,
            pg_catalog.pg_get_constraintdef(con.oid, true)  AS definition,
            con.convalidated                                AS is_validated,
            ARRAY(
                SELECT a.attname
                FROM pg_catalog.pg_attribute a
                WHERE a.attrelid = con.conrelid
                  AND a.attnum = ANY(con.conkey)
                ORDER BY array_position(con.conkey, a.attnum)
            )                                               AS columns
        FROM pg_catalog.pg_constraint con
        JOIN pg_catalog.pg_class c      ON c.oid = con.conrelid
        JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
        WHERE {" AND ".join(where)}
        ORDER BY c.relname, con.contype, con.conname
    """
    return sql, params


def list_foreign_keys(*, schema: str, table: str | None) -> SqlAndParams:
    """Foreign keys with both sides resolved and the referential actions spelled out.

    Resolving the referenced table and columns here saves an agent from having to join
    catalogs itself, and the ON DELETE / ON UPDATE actions are what tell it whether a
    delete will cascade.
    """
    where = ["n.nspname = $1", "con.contype = 'f'"]
    params: list[Any] = [schema]

    if table is not None:
        params.append(table)
        where.append(f"c.relname = ${len(params)}")

    sql = f"""
        SELECT
            n.nspname                                       AS schema,
            c.relname                                       AS table,
            con.conname                                     AS name,
            ARRAY(
                SELECT a.attname
                FROM pg_catalog.pg_attribute a
                WHERE a.attrelid = con.conrelid
                  AND a.attnum = ANY(con.conkey)
                ORDER BY array_position(con.conkey, a.attnum)
            )                                               AS columns,
            fn.nspname                                      AS references_schema,
            fc.relname                                      AS references_table,
            ARRAY(
                SELECT a.attname
                FROM pg_catalog.pg_attribute a
                WHERE a.attrelid = con.confrelid
                  AND a.attnum = ANY(con.confkey)
                ORDER BY array_position(con.confkey, a.attnum)
            )                                               AS references_columns,
            CASE con.confdeltype
                WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT'
                WHEN 'c' THEN 'CASCADE'   WHEN 'n' THEN 'SET NULL'
                WHEN 'd' THEN 'SET DEFAULT' ELSE con.confdeltype::text
            END                                             AS on_delete,
            CASE con.confupdtype
                WHEN 'a' THEN 'NO ACTION' WHEN 'r' THEN 'RESTRICT'
                WHEN 'c' THEN 'CASCADE'   WHEN 'n' THEN 'SET NULL'
                WHEN 'd' THEN 'SET DEFAULT' ELSE con.confupdtype::text
            END                                             AS on_update,
            pg_catalog.pg_get_constraintdef(con.oid, true)  AS definition
        FROM pg_catalog.pg_constraint con
        JOIN pg_catalog.pg_class c      ON c.oid = con.conrelid
        JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_class fc     ON fc.oid = con.confrelid
        JOIN pg_catalog.pg_namespace fn ON fn.oid = fc.relnamespace
        WHERE {" AND ".join(where)}
        ORDER BY c.relname, con.conname
    """
    return sql, params


def primary_key(*, schema: str, table: str) -> SqlAndParams:
    """Primary-key column names in key order.

    ``array_position`` on ``conkey`` preserves the declared column order, which matters
    for composite keys: ``(tenant_id, id)`` and ``(id, tenant_id)`` index differently.
    """
    sql = """
        SELECT ARRAY(
            SELECT a.attname
            FROM pg_catalog.pg_attribute a
            WHERE a.attrelid = con.conrelid
              AND a.attnum = ANY(con.conkey)
            ORDER BY array_position(con.conkey, a.attnum)
        ) AS columns
        FROM pg_catalog.pg_constraint con
        JOIN pg_catalog.pg_class c      ON c.oid = con.conrelid
        JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relname = $2 AND con.contype = 'p'
    """
    return sql, [schema, table]


def list_triggers(*, schema: str, table: str | None) -> SqlAndParams:
    """User-defined triggers.

    ``NOT tgisinternal`` filters out the triggers PostgreSQL creates to enforce foreign
    keys, which would otherwise swamp the real ones and confuse an agent into thinking a
    table has trigger logic it does not have.
    """
    where = ["n.nspname = $1", "NOT tg.tgisinternal"]
    params: list[Any] = [schema]

    if table is not None:
        params.append(table)
        where.append(f"c.relname = ${len(params)}")

    sql = f"""
        SELECT
            n.nspname                                   AS schema,
            c.relname                                   AS table,
            tg.tgname                                   AS name,
            pg_catalog.pg_get_triggerdef(tg.oid, true)  AS definition,
            tg.tgenabled <> 'D'                         AS enabled,
            p.proname                                   AS function,
            CASE
                WHEN (tg.tgtype::int & 2) <> 0 THEN 'BEFORE'
                WHEN (tg.tgtype::int & 64) <> 0 THEN 'INSTEAD OF'
                ELSE 'AFTER'
            END                                         AS timing,
            ARRAY_REMOVE(ARRAY[
                CASE WHEN (tg.tgtype::int & 4)  <> 0 THEN 'INSERT' END,
                CASE WHEN (tg.tgtype::int & 8)  <> 0 THEN 'DELETE' END,
                CASE WHEN (tg.tgtype::int & 16) <> 0 THEN 'UPDATE' END,
                CASE WHEN (tg.tgtype::int & 32) <> 0 THEN 'TRUNCATE' END
            ], NULL)                                    AS events,
            CASE WHEN (tg.tgtype::int & 1) <> 0 THEN 'ROW' ELSE 'STATEMENT' END AS level
        FROM pg_catalog.pg_trigger tg
        JOIN pg_catalog.pg_class c      ON c.oid = tg.tgrelid
        JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_proc p       ON p.oid = tg.tgfoid
        WHERE {" AND ".join(where)}
        ORDER BY c.relname, tg.tgname
    """
    return sql, params
