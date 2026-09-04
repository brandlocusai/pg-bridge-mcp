"""Catalog queries for database-level metadata: version, extensions, types, functions."""

from __future__ import annotations

from typing import Any

SqlAndParams = tuple[str, list[Any]]


def database_info() -> SqlAndParams:
    sql = """
        SELECT
            current_database()                          AS database,
            current_user                                AS current_user,
            session_user                                AS session_user,
            current_schema()                            AS current_schema,
            current_setting('search_path')              AS search_path,
            current_setting('server_encoding')          AS server_encoding,
            current_setting('TimeZone')                 AS timezone,
            pg_catalog.pg_database_size(
                current_database())                     AS size_bytes,
            pg_catalog.pg_size_pretty(
                pg_catalog.pg_database_size(current_database())) AS size,
            d.datcollate                                AS collation,
            d.datctype                                  AS ctype,
            pg_catalog.pg_get_userbyid(d.datdba)        AS owner,
            pg_catalog.pg_postmaster_start_time()       AS server_started_at,
            current_setting('transaction_read_only')    AS transaction_read_only
        FROM pg_catalog.pg_database d
        WHERE d.datname = current_database()
    """
    return sql, []


def postgres_version() -> SqlAndParams:
    """Server version, both as text and as a comparable integer.

    ``server_version_num`` is included because catalog shapes change between major
    versions; an agent comparing ``150000`` is more reliable than one parsing
    "15.4 (Debian ...)".
    """
    sql = """
        SELECT
            version()                                       AS version,
            current_setting('server_version')               AS server_version,
            current_setting('server_version_num')::int      AS server_version_num
    """
    return sql, []


def list_extensions() -> SqlAndParams:
    """Installed extensions, plus the newest available version of each.

    The ``default_version`` comparison is what answers "is pgvector out of date here?",
    which otherwise needs two separate lookups.
    """
    sql = """
        SELECT
            e.extname                                   AS name,
            e.extversion                                AS installed_version,
            av.default_version                          AS available_version,
            n.nspname                                   AS schema,
            obj_description(e.oid, 'pg_extension')      AS comment
        FROM pg_catalog.pg_extension e
        JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
        LEFT JOIN pg_catalog.pg_available_extensions av ON av.name = e.extname
        ORDER BY e.extname
    """
    return sql, []


def list_enum_types(*, schema: str | None, allowed: tuple[str, ...]) -> SqlAndParams:
    """Enum types with their labels, in declaration order.

    Worth its own tool: agents guess enum labels wrong constantly, and an invalid label
    produces a runtime error rather than an empty result, so a wrong guess costs a whole
    turn. ``enumsortorder`` gives the declared order, which is also the comparison order.
    """
    where = ["t.typtype = 'e'"]
    params: list[Any] = []

    if schema is not None:
        params.append(schema)
        where.append(f"n.nspname = ${len(params)}")
    if allowed:
        params.append(list(allowed))
        where.append(f"n.nspname = ANY(${len(params)})")

    sql = f"""
        SELECT
            n.nspname                                   AS schema,
            t.typname                                   AS name,
            ARRAY(
                SELECT e.enumlabel
                FROM pg_catalog.pg_enum e
                WHERE e.enumtypid = t.oid
                ORDER BY e.enumsortorder
            )                                           AS values,
            obj_description(t.oid, 'pg_type')           AS comment
        FROM pg_catalog.pg_type t
        JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
        WHERE {" AND ".join(where)}
        ORDER BY n.nspname, t.typname
    """
    return sql, params


def list_functions(*, schema: str | None, allowed: tuple[str, ...]) -> SqlAndParams:
    """User-defined functions and procedures.

    Extension-owned functions are excluded via ``pg_depend``: installing PostGIS or
    pgvector adds hundreds of functions that are not part of the application's schema and
    would bury the ones that are.
    """
    where = [
        "p.prokind IN ('f', 'p', 'a', 'w')",
        "n.nspname NOT IN ('pg_catalog', 'information_schema')",
        # Not owned by an extension.
        """NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_depend d
            WHERE d.objid = p.oid AND d.deptype = 'e'
        )""",
    ]
    params: list[Any] = []

    if schema is not None:
        params.append(schema)
        where.append(f"n.nspname = ${len(params)}")
    if allowed:
        params.append(list(allowed))
        where.append(f"n.nspname = ANY(${len(params)})")

    sql = f"""
        SELECT
            n.nspname                                       AS schema,
            p.proname                                       AS name,
            CASE p.prokind
                WHEN 'f' THEN 'function'  WHEN 'p' THEN 'procedure'
                WHEN 'a' THEN 'aggregate' WHEN 'w' THEN 'window'
            END                                             AS kind,
            pg_catalog.pg_get_function_arguments(p.oid)     AS arguments,
            pg_catalog.pg_get_function_result(p.oid)        AS returns,
            l.lanname                                       AS language,
            CASE p.provolatile
                WHEN 'i' THEN 'immutable' WHEN 's' THEN 'stable'
                ELSE 'volatile'
            END                                             AS volatility,
            p.prosecdef                                     AS security_definer,
            obj_description(p.oid, 'pg_proc')               AS comment
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_catalog.pg_language l  ON l.oid = p.prolang
        WHERE {" AND ".join(where)}
        ORDER BY n.nspname, p.proname
    """
    return sql, params
