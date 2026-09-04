"""Health and performance diagnostics tools (L5).

These read the cumulative statistics views, and each one returns *interpretation*
alongside the raw counters. A model handed ``blks_hit=918273`` and ``blks_read=42``
cannot reliably tell whether that is good; handed ``cache_hit_ratio: 0.9999`` plus
"healthy, the working set fits in shared buffers" it can.

Two honesty requirements run through this module:

* Statistics are cumulative since the last ``pg_stat_reset()``, so ``stats_age`` is
  reported. A zero scan count on an index means nothing if statistics were reset an hour
  ago, and an agent that does not know that will recommend dropping a busy index.
* Managed PostgreSQL often restricts these views: a non-superuser sees its own sessions
  only in ``pg_stat_activity``. Where data may be partial, the response says so rather
  than presenting a truncated picture as complete.
"""

from __future__ import annotations

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from app.catalog import stats as catalog_stats
from app.context import AppContext, ToolDeps
from app.db.pool import Database
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.tools._shared import db_of, fetch_dicts, fetch_one, normalize_schema

READ_ONLY_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)

# Below this, the working set is not being served from shared buffers and most reads are
# hitting disk. 0.99 is normal for a well-sized OLTP database.
CACHE_HIT_WARN = 0.95
# Above this fraction of dead tuples, sequential scans are reading mostly garbage and
# autovacuum is not keeping up.
DEAD_TUPLE_WARN = 20.0
# Fraction of connections in use above which capacity becomes a real concern.
CONNECTION_WARN = 0.8


async def database_health_impl(db: Database) -> dict[str, Any]:
    sql, params = catalog_stats.database_health()
    health = await fetch_one(db, sql, params) or {}

    findings: list[str] = []
    status = "healthy"

    cache_ratio = _as_float(health.get("cache_hit_ratio"))
    if cache_ratio is not None and cache_ratio < CACHE_HIT_WARN:
        status = "degraded"
        findings.append(
            f"Cache hit ratio is {cache_ratio:.2%}, below {CACHE_HIT_WARN:.0%}. The "
            "working set does not fit in shared_buffers, so most reads are hitting disk."
        )

    rollback_ratio = _as_float(health.get("rollback_ratio"))
    if rollback_ratio is not None and rollback_ratio > 0.1:
        status = "degraded"
        findings.append(
            f"{rollback_ratio:.1%} of transactions roll back, which usually means the "
            "application is erroring rather than choosing to abort."
        )

    deadlocks = health.get("deadlocks") or 0
    if isinstance(deadlocks, int) and deadlocks > 0:
        findings.append(
            f"{deadlocks} deadlock(s) recorded since statistics were last reset."
        )

    if health.get("in_recovery"):
        findings.append(
            "This server is in recovery (a standby), so it is read-only regardless of "
            "this server's configuration."
        )

    if not findings:
        findings.append("No problems detected in the database-level statistics.")

    return {
        "status": status,
        **health,
        "findings": findings,
        "note": (
            "Counters are cumulative since stats_reset_at, not a point-in-time sample."
        ),
    }


async def connection_stats_impl(db: Database) -> dict[str, Any]:
    sql, params = catalog_stats.connection_stats()
    summary = await fetch_one(db, sql, params) or {}

    breakdown_sql, breakdown_params = catalog_stats.activity_by_state()
    breakdown = await fetch_dicts(db, breakdown_sql, breakdown_params)

    findings: list[str] = []
    total = summary.get("total") or 0
    maximum = summary.get("max_connections") or 0
    if isinstance(total, int) and isinstance(maximum, int) and maximum:
        usage = total / maximum
        summary["usage_ratio"] = round(usage, 4)
        if usage > CONNECTION_WARN:
            findings.append(
                f"{total} of {maximum} connection slots are in use ({usage:.0%}). "
                "New connections will start failing as this approaches the limit."
            )

    idle_in_txn = summary.get("idle_in_transaction") or 0
    if isinstance(idle_in_txn, int) and idle_in_txn > 0:
        findings.append(
            f"{idle_in_txn} connection(s) are idle inside a transaction. These hold locks "
            "and prevent VACUUM from cleaning up rows."
        )

    return {
        **summary,
        "by_state": breakdown,
        # This server's own pool, so an agent can tell "the database is busy" from
        # "this MCP server is at its own limit".
        "mcp_server_pools": db.stats(),
        "findings": findings or ["Connection usage looks normal."],
        "note": (
            "A non-superuser role may only see its own sessions here, so counts can be "
            "lower than the database's true totals."
        ),
    }


async def table_stats_impl(
    db: Database, deps: ToolDeps, *, schema: str | None = None, limit: int = 25
) -> dict[str, Any]:
    resolved = normalize_schema(schema, deps)
    sql, params = catalog_stats.table_stats(
        schema=resolved, allowed=deps.allowed_schemas, limit=limit
    )
    rows = await fetch_dicts(db, sql, params)

    findings: list[str] = []
    for row in rows:
        dead_percent = _as_float(row.get("dead_tuple_percent")) or 0.0
        if dead_percent > DEAD_TUPLE_WARN:
            findings.append(
                f"{row['schema']}.{row['table']} is {dead_percent:.1f}% dead tuples "
                f"({row.get('dead_rows')} rows); autovacuum may not be keeping up."
            )

        seq_scans = row.get("sequential_scans") or 0
        idx_scans = row.get("index_scans") or 0
        live = row.get("live_rows") or 0
        # A large table read mostly by sequential scan is the classic missing-index
        # signature. Small tables are excluded: a seq scan of 200 rows is optimal.
        if isinstance(seq_scans, int) and seq_scans > 100 and live > 10_000 and (
            not isinstance(idx_scans, int) or idx_scans < seq_scans
        ):
            findings.append(
                f"{row['schema']}.{row['table']} has {seq_scans} sequential scans against "
                f"{idx_scans} index scans over ~{live} rows; it may be missing an index."
            )

    return {
        "schema": resolved,
        "tables": rows,
        "count": len(rows),
        "findings": findings or ["No table-level problems detected."],
    }


async def index_stats_impl(
    db: Database, deps: ToolDeps, *, schema: str | None = None, limit: int = 50
) -> dict[str, Any]:
    resolved = normalize_schema(schema, deps)
    sql, params = catalog_stats.index_stats(
        schema=resolved, allowed=deps.allowed_schemas, limit=limit
    )
    rows = await fetch_dicts(db, sql, params)

    unused = [row for row in rows if row.get("likely_unused")]
    wasted_bytes = sum(int(row.get("size_bytes") or 0) for row in unused)

    findings: list[str] = []
    if unused:
        findings.append(
            f"{len(unused)} index(es) have never been scanned, occupying "
            f"{_human_bytes(wasted_bytes)}. Each one still costs write throughput. "
            "Confirm against stats_reset_at before dropping any of them."
        )
    else:
        findings.append("Every index in scope has been used at least once.")

    return {
        "schema": resolved,
        "indexes": rows,
        "count": len(rows),
        "likely_unused_count": len(unused),
        "findings": findings,
        "note": (
            "Scan counts are cumulative since the statistics were last reset. A recently "
            "restored or reset database will show low counts for indexes that are in use."
        ),
    }


def _as_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _human_bytes(value: int) -> str:
    size = float(value)
    for unit in ("bytes", "kB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    @mcp.tool(
        name="database_health",
        description=(
            "Overall database health: cache hit ratio, rollback ratio, deadlocks, "
            "temp-file usage and uptime, with the problems named."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def database_health(ctx: Context[AppContext]) -> dict[str, Any]:
        async with error_boundary(translator, "database_health"):
            return await database_health_impl(db_of(ctx))

    @mcp.tool(
        name="connection_stats",
        description=(
            "Connection counts by state, slot usage against max_connections, and this "
            "MCP server's own pool. Use when the database seems unresponsive."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def connection_stats(ctx: Context[AppContext]) -> dict[str, Any]:
        async with error_boundary(translator, "connection_stats"):
            return await connection_stats_impl(db_of(ctx))

    @mcp.tool(
        name="table_stats",
        description=(
            "Per-table access patterns, dead-tuple ratios, sizes and vacuum times, "
            "largest first. Use to find bloated tables and missing indexes."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def table_stats(
        ctx: Context[AppContext],
        schema: Annotated[
            str | None,
            Field(default=None, description="Restrict to one schema. Omit for all."),
        ] = None,
        limit: Annotated[
            int, Field(default=25, description="Number of tables to report.", ge=1, le=500)
        ] = 25,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "table_stats"):
            return await table_stats_impl(db_of(ctx), deps, schema=schema, limit=limit)

    @mcp.tool(
        name="index_stats",
        description=(
            "Index usage counts and sizes, least-used first, flagging indexes that have "
            "never been scanned. Use to find indexes that only cost write throughput."
        ),
        annotations=READ_ONLY_TOOL,
    )
    async def index_stats(
        ctx: Context[AppContext],
        schema: Annotated[
            str | None,
            Field(default=None, description="Restrict to one schema. Omit for all."),
        ] = None,
        limit: Annotated[
            int, Field(default=50, description="Number of indexes to report.", ge=1, le=500)
        ] = 50,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "index_stats"):
            return await index_stats_impl(db_of(ctx), deps, schema=schema, limit=limit)

