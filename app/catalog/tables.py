"""Catalog queries for schemas, tables, columns and views (L3).

Each function returns a ``(sql, params)`` tuple rather than exposing a bare SQL constant.
That is deliberate: a module of string constants invites ``f"... WHERE table = '{name}'"``
at the call site, whereas returning the parameters alongside the SQL makes the
parameterized form the path of least resistance.

All of these read ``pg_catalog`` rather than ``information_schema``. ``information_schema``
is standard but slow (it is a stack of views with wide joins) and it hides objects the
current role cannot access, which makes "why can't I see my table?" hard to answer.
``pg_catalog`` is PostgreSQL-specific, which is fine — this server is PostgreSQL-only.
"""

from __future__ import annotations

from typing import Any

SqlAndParams = tuple[str, list[Any]]

# Schemas that are never interesting to an agent exploring a database.
_SYSTEM_SCHEMA_FILTER = "n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')"
_SYSTEM_SCHEMA_PREFIX = "n.nspname NOT LIKE 'pg_temp%' AND n.nspname NOT LIKE 'pg_toast%'"


def list_schemas(*, include_system: bool, allowed: tuple[str, ...]) -> SqlAndParams:
    where = ["true"]
    params: list[Any] = []

    if not include_system:
        where.append(_SYSTEM_SCHEMA_FILTER)
        where.append(_SYSTEM_SCHEMA_PREFIX)
    if allowed:
        params.append(list(allowed))
        where.append(f"n.nspname = ANY(${len(params)})")

    sql = f"""
        SELECT
            n.nspname                                   AS schema,
            pg_catalog.pg_get_userbyid(n.nspowner)      AS owner,
            obj_description(n.oid, 'pg_namespace')      AS comment,
            (SELECT count(*) FROM pg_catalog.pg_class c
              WHERE c.relnamespace = n.oid AND c.relkind IN ('r', 'p')) AS table_count
        FROM pg_catalog.pg_namespace n
        WHERE {" AND ".join(where)}
        ORDER BY n.nspname
    """
    return sql, params


def list_tables(
    *, schema: str | None, include_system: bool, allowed: tuple[str, ...]
) -> SqlAndParams:
    """List ordinary and partitioned tables with size and row estimates.

    ``reltuples`` is the planner's estimate, not a count. That is the right trade-off
    here: an exact ``COUNT(*)`` on every table in a large database would take minutes,
    and an agent deciding which table to look at only needs the order of magnitude.
    ``count_rows`` exists for when the exact number matters.
    """
    where = ["c.relkind IN ('r', 'p')"]
    params: list[Any] = []

    if schema is not None:
        params.append(schema)
        where.append(f"n.nspname = ${len(params)}")
    elif not include_system:
        where.append(_SYSTEM_SCHEMA_FILTER)
        where.append(_SYSTEM_SCHEMA_PREFIX)

    if allowed:
        params.append(list(allowed))
        where.append(f"n.nspname = ANY(${len(params)})")

    sql = f"""
        SELECT
            n.nspname                                       AS schema,
            c.relname                                       AS name,
            CASE c.relkind WHEN 'p' THEN 'partitioned' ELSE 'table' END AS kind,
            pg_catalog.pg_get_userbyid(c.relowner)          AS owner,
            c.reltuples::bigint                             AS estimated_rows,
            pg_catalog.pg_total_relation_size(c.oid)        AS total_bytes,
            pg_catalog.pg_size_pretty(
                pg_catalog.pg_total_relation_size(c.oid))   AS total_size,
            obj_description(c.oid, 'pg_class')              AS comment,
            c.relrowsecurity                                AS row_level_security
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE {" AND ".join(where)}
        ORDER BY n.nspname, c.relname
    """
    return sql, params


def list_views(
    *, schema: str | None, include_system: bool, allowed: tuple[str, ...]
) -> SqlAndParams:
    """List views and materialized views together, flagged by kind.

    Both in one tool because an agent exploring a schema does not know or care which it
    is looking for, and a materialized view is queried exactly like a table.
    """
    where = ["c.relkind IN ('v', 'm')"]
    params: list[Any] = []

    if schema is not None:
        params.append(schema)
        where.append(f"n.nspname = ${len(params)}")
    elif not include_system:
        where.append(_SYSTEM_SCHEMA_FILTER)
        where.append(_SYSTEM_SCHEMA_PREFIX)

    if allowed:
        params.append(list(allowed))
        where.append(f"n.nspname = ANY(${len(params)})")

    sql = f"""
        SELECT
            n.nspname                                   AS schema,
            c.relname                                   AS name,
            CASE c.relkind
                WHEN 'm' THEN 'materialized_view'
                ELSE 'view'
            END                                         AS kind,
            pg_catalog.pg_get_userbyid(c.relowner)      AS owner,
            obj_description(c.oid, 'pg_class')          AS comment,
            c.relispopulated                            AS is_populated,
            pg_catalog.pg_get_viewdef(c.oid, true)      AS definition
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE {" AND ".join(where)}
        ORDER BY n.nspname, c.relname
    """
    return sql, params


def list_columns(*, schema: str, table: str) -> SqlAndParams:
    """Column definitions for one relation.

    ``format_type`` is used rather than assembling the type from ``typname`` plus
    modifiers, because it renders ``numeric(10,2)`` and ``varchar(50)`` the way a human
    (and a model) expects to see them.
    """
    sql = """
        SELECT
            a.attnum                                            AS position,
            a.attname                                           AS name,
            pg_catalog.format_type(a.atttypid, a.atttypmod)     AS data_type,
            t.typname                                           AS base_type,
            NOT a.attnotnull                                    AS nullable,
            pg_catalog.pg_get_expr(d.adbin, d.adrelid)          AS default_value,
            a.attidentity <> ''                                 AS is_identity,
            a.attgenerated <> ''                                AS is_generated,
            col_description(a.attrelid, a.attnum)               AS comment,
            coll.collname                                       AS collation
        FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c      ON c.oid = a.attrelid
        JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_type t       ON t.oid = a.atttypid
        LEFT JOIN pg_catalog.pg_attrdef d
               ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        LEFT JOIN pg_catalog.pg_collation coll ON coll.oid = a.attcollation
        WHERE n.nspname = $1
          AND c.relname = $2
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY a.attnum
    """
    return sql, [schema, table]


def relation_exists(*, schema: str, table: str) -> SqlAndParams:
    """Check a relation exists and report its kind.

    Called before the CRUD tools build any SQL, so a bad identifier produces a clear
    "no such table" instead of a syntax error from a half-built statement.
    """
    sql = """
        SELECT c.relkind
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relname = $2
    """
    return sql, [schema, table]


def column_names(*, schema: str, table: str) -> SqlAndParams:
    """Just the column names of a relation, for validating CRUD arguments."""
    sql = """
        SELECT a.attname AS name
        FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c     ON c.oid = a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1
          AND c.relname = $2
          AND a.attnum > 0
          AND NOT a.attisdropped
    """
    return sql, [schema, table]


def table_comment(*, schema: str, table: str) -> SqlAndParams:
    sql = """
        SELECT
            obj_description(c.oid, 'pg_class')          AS comment,
            c.reltuples::bigint                         AS estimated_rows,
            pg_catalog.pg_total_relation_size(c.oid)    AS total_bytes,
            pg_catalog.pg_size_pretty(
                pg_catalog.pg_total_relation_size(c.oid)) AS total_size,
            c.relrowsecurity                            AS row_level_security,
            CASE c.relkind
                WHEN 'r' THEN 'table'
                WHEN 'p' THEN 'partitioned'
                WHEN 'v' THEN 'view'
                WHEN 'm' THEN 'materialized_view'
                WHEN 'f' THEN 'foreign_table'
                ELSE c.relkind::text
            END                                         AS kind
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relname = $2
    """
    return sql, [schema, table]
