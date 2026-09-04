"""Catalog queries for diagnostics: activity, table and index statistics (L3).

These read the cumulative statistics views (``pg_stat_user_tables``,
``pg_stat_user_indexes``, ``pg_stat_activity``). Two caveats the tools surface to the
agent rather than hiding:

* The counters are cumulative since the last ``pg_stat_reset()``, so a low
  ``idx_scan`` on a recently-restored database does not mean an index is unused.
* On managed PostgreSQL the current role often cannot see other sessions' queries in
  ``pg_stat_activity`` (they show as null), and ``pg_stat_statements`` is frequently not
  installed. Both degrade to partial data rather than an error.
"""

from __future__ import annotations

from typing import Any

SqlAndParams = tuple[str, list[Any]]


def connection_stats() -> SqlAndParams:
    """Connection counts by state, plus the configured maximum.

    ``max_connections`` is included because a raw count of 80 means nothing without it;
    80 out of 100 is an incident and 80 out of 500 is a Tuesday.
    """
    sql = """
        SELECT
            (SELECT current_setting('max_connections')::int)        AS max_connections,
            count(*)                                                AS total,
            count(*) FILTER (WHERE state = 'active')                AS active,
            count(*) FILTER (WHERE state = 'idle')                  AS idle,
            count(*) FILTER (WHERE state = 'idle in transaction')   AS idle_in_transaction,
            count(*) FILTER (WHERE wait_event_type = 'Lock')        AS waiting_on_lock,
            count(*) FILTER (WHERE datname = current_database())    AS current_database,
            max(EXTRACT(EPOCH FROM (now() - query_start)))
                FILTER (WHERE state = 'active')                     AS longest_query_seconds,
            max(EXTRACT(EPOCH FROM (now() - xact_start)))
                FILTER (WHERE xact_start IS NOT NULL)               AS longest_transaction_seconds
        FROM pg_catalog.pg_stat_activity
    """
    return sql, []


def activity_by_state() -> SqlAndParams:
    """Per-database, per-state breakdown, for spotting a noisy neighbour."""
    sql = """
        SELECT
            coalesce(datname, '(none)')     AS database,
            coalesce(state, '(none)')       AS state,
            coalesce(wait_event_type, '')   AS wait_event_type,
            count(*)                        AS connections
        FROM pg_catalog.pg_stat_activity
        GROUP BY 1, 2, 3
        ORDER BY connections DESC
        LIMIT 50
    """
    return sql, []


def table_stats(*, schema: str | None, allowed: tuple[str, ...], limit: int) -> SqlAndParams:
    """Per-table access patterns, dead-tuple ratio and size.

    ``dead_tuple_percent`` is the actionable number here: a table with 40% dead tuples is
    bloated, which slows every sequential scan over it and usually means autovacuum is
    not keeping up.
    """
    where = ["true"]
    params: list[Any] = []

    if schema is not None:
        params.append(schema)
        where.append(f"s.schemaname = ${len(params)}")
    if allowed:
        params.append(list(allowed))
        where.append(f"s.schemaname = ANY(${len(params)})")

    params.append(limit)
    limit_placeholder = f"${len(params)}"

    sql = f"""
        SELECT
            s.schemaname                                    AS schema,
            s.relname                                       AS table,
            s.n_live_tup                                    AS live_rows,
            s.n_dead_tup                                    AS dead_rows,
            CASE WHEN (s.n_live_tup + s.n_dead_tup) > 0
                 THEN round(100.0 * s.n_dead_tup
                            / (s.n_live_tup + s.n_dead_tup), 2)
                 ELSE 0
            END                                             AS dead_tuple_percent,
            s.seq_scan                                      AS sequential_scans,
            s.seq_tup_read                                  AS sequential_rows_read,
            s.idx_scan                                      AS index_scans,
            s.n_tup_ins                                     AS inserts,
            s.n_tup_upd                                     AS updates,
            s.n_tup_del                                     AS deletes,
            s.n_tup_hot_upd                                 AS hot_updates,
            s.last_vacuum                                   AS last_vacuum,
            s.last_autovacuum                               AS last_autovacuum,
            s.last_analyze                                  AS last_analyze,
            s.last_autoanalyze                              AS last_autoanalyze,
            pg_catalog.pg_total_relation_size(c.oid)        AS total_bytes,
            pg_catalog.pg_size_pretty(
                pg_catalog.pg_total_relation_size(c.oid))   AS total_size
        FROM pg_catalog.pg_stat_user_tables s
        -- Join on relid (the relation OID) rather than on schema+name: it is exact,
        -- index-backed, and cannot ambiguously match a same-named table elsewhere.
        JOIN pg_catalog.pg_class c ON c.oid = s.relid
        WHERE {" AND ".join(where)}
        ORDER BY pg_catalog.pg_total_relation_size(c.oid) DESC
        LIMIT {limit_placeholder}
    """
    return sql, params


def index_stats(*, schema: str | None, allowed: tuple[str, ...], limit: int) -> SqlAndParams:
    """Per-index usage and size, ordered so the wasteful ones surface first.

    Sorted by scan count ascending then size descending, because the interesting row is
    "large index that nothing reads" — it costs write throughput and disk for no benefit.
    """
    where = ["true"]
    params: list[Any] = []

    if schema is not None:
        params.append(schema)
        where.append(f"s.schemaname = ${len(params)}")
    if allowed:
        params.append(list(allowed))
        where.append(f"s.schemaname = ANY(${len(params)})")

    params.append(limit)
    limit_placeholder = f"${len(params)}"

    sql = f"""
        SELECT
            s.schemaname                                        AS schema,
            s.relname                                           AS table,
            s.indexrelname                                      AS index,
            s.idx_scan                                          AS scans,
            s.idx_tup_read                                      AS tuples_read,
            s.idx_tup_fetch                                     AS tuples_fetched,
            x.indisunique                                       AS is_unique,
            x.indisprimary                                      AS is_primary,
            pg_catalog.pg_relation_size(s.indexrelid)           AS size_bytes,
            pg_catalog.pg_size_pretty(
                pg_catalog.pg_relation_size(s.indexrelid))      AS size,
            (s.idx_scan = 0 AND NOT x.indisprimary
                          AND NOT x.indisunique)                AS likely_unused
        FROM pg_catalog.pg_stat_user_indexes s
        JOIN pg_catalog.pg_index x ON x.indexrelid = s.indexrelid
        WHERE {" AND ".join(where)}
        ORDER BY s.idx_scan ASC, pg_catalog.pg_relation_size(s.indexrelid) DESC
        LIMIT {limit_placeholder}
    """
    return sql, params


def database_health() -> SqlAndParams:
    """A single-row health snapshot.

    The cache hit ratio and transaction-rollback ratio are the two numbers that
    characterise a database's health without needing a baseline: a hit ratio below ~0.95
    means the working set does not fit in shared buffers, and a high rollback ratio means
    the application is erroring rather than committing.
    """
    sql = """
        SELECT
            current_database()                              AS database,
            pg_catalog.pg_size_pretty(
                pg_catalog.pg_database_size(current_database())) AS size,
            s.numbackends                                   AS connections,
            s.xact_commit                                   AS commits,
            s.xact_rollback                                 AS rollbacks,
            CASE WHEN (s.xact_commit + s.xact_rollback) > 0
                 THEN round(s.xact_rollback::numeric
                            / (s.xact_commit + s.xact_rollback), 4)
                 ELSE 0
            END                                             AS rollback_ratio,
            CASE WHEN (s.blks_hit + s.blks_read) > 0
                 THEN round(s.blks_hit::numeric
                            / (s.blks_hit + s.blks_read), 4)
                 ELSE NULL
            END                                             AS cache_hit_ratio,
            s.deadlocks                                     AS deadlocks,
            s.temp_files                                    AS temp_files,
            pg_catalog.pg_size_pretty(s.temp_bytes)         AS temp_bytes,
            s.stats_reset                                   AS stats_reset_at,
            EXTRACT(EPOCH FROM (
                now() - pg_catalog.pg_postmaster_start_time()))::bigint AS uptime_seconds,
            pg_catalog.pg_is_in_recovery()                  AS in_recovery
        FROM pg_catalog.pg_stat_database s
        WHERE s.datname = current_database()
    """
    return sql, []


def long_running_queries(*, min_seconds: float, limit: int) -> SqlAndParams:
    """Currently-running statements older than a threshold.

    The query text is deliberately included: this is the one diagnostic where seeing the
    statement is the whole point. It is bounded to 500 characters so a machine-generated
    query with a 10,000-element ``IN`` list cannot flood the response.
    """
    sql = """
        SELECT
            pid                                             AS pid,
            coalesce(usename, '')                           AS username,
            coalesce(application_name, '')                  AS application,
            coalesce(state, '')                             AS state,
            coalesce(wait_event_type, '')                   AS wait_event_type,
            coalesce(wait_event, '')                        AS wait_event,
            round(EXTRACT(EPOCH FROM (now() - query_start))::numeric, 2) AS running_seconds,
            left(coalesce(query, ''), 500)                  AS query
        FROM pg_catalog.pg_stat_activity
        WHERE state <> 'idle'
          AND query_start IS NOT NULL
          AND pid <> pg_backend_pid()
          AND EXTRACT(EPOCH FROM (now() - query_start)) >= $1
        ORDER BY query_start ASC
        LIMIT $2
    """
    return sql, [min_seconds, limit]
