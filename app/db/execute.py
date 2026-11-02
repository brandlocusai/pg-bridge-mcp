"""Query execution: the bridge between validated SQL and bounded results (L3).

Every function here takes an explicit :class:`Database` and :class:`SqlPolicy` so it can
be unit-tested against a fake database with no MCP machinery involved. The MCP tool
functions in ``app/tools`` are thin adapters over these.

A rule that holds throughout this module and is enforced by a test: **user SQL is never
passed to ``conn.execute()``**. asyncpg's ``execute()`` uses the simple query protocol
when given no arguments, and its own docstring notes it "can execute many SQL commands at
once" — so ``SELECT 1; DROP TABLE users`` would run both halves. ``fetch``, ``fetchval``
and ``cursor`` all use the extended protocol, which rejects multi-statement input at the
wire level. That makes the protocol a second, independent line of defence behind the
parser's own multi-statement check.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from app.config.logging import get_logger
from app.config.settings import CLIENT_TIMEOUT_MARGIN_SECONDS, Settings
from app.db import exposure
from app.db.pool import Database
from app.db.results import QueryResult, build_result, parse_command_tag
from app.exceptions import FeatureDisabledError
from app.observability.redact import truncate_sql
from app.sql.parse import ParsedStatement
from app.sql.policy import SqlPolicy, validate_read_query, validate_statement

log = get_logger(__name__)

# Above this estimated cost, a filtered sequential scan is doing enough page reads to be
# worth reporting. PostgreSQL costs a scan of a handful of pages at ~1-2, and a scan of a
# few thousand rows at ~90, so this separates "a scan is the right plan here" from "an
# index would avoid real work" without needing the table's size.
_SEQ_SCAN_COST_THRESHOLD = 20.0


class Limits:
    """Output caps, resolved from settings once and passed down explicitly."""

    __slots__ = ("max_bytes", "max_cell_chars", "max_rows")

    def __init__(self, max_rows: int, max_bytes: int, max_cell_chars: int) -> None:
        self.max_rows = max_rows
        self.max_bytes = max_bytes
        self.max_cell_chars = max_cell_chars

    @classmethod
    def from_settings(cls, settings: Settings) -> Limits:
        return cls(
            max_rows=settings.max_result_rows,
            max_bytes=settings.max_result_bytes,
            max_cell_chars=settings.max_cell_chars,
        )

    def with_rows(self, requested: int | None) -> Limits:
        """Honour a smaller caller-supplied row limit, never a larger one."""
        if requested is None:
            return self
        return Limits(
            max_rows=max(1, min(requested, self.max_rows)),
            max_bytes=self.max_bytes,
            max_cell_chars=self.max_cell_chars,
        )


async def run_read_query(
    db: Database,
    sql: str,
    *,
    params: Sequence[Any] = (),
    limits: Limits,
    log_sql: bool = False,
) -> QueryResult:
    """Run a SELECT and return a bounded result set.

    Uses a server-side cursor rather than ``fetch()``. A ``SELECT * FROM huge_table``
    would otherwise transfer every row into this process before any limit was applied,
    which is how a container gets OOM-killed by a single tool call. With a cursor we pull
    ``max_rows + 1`` rows and stop; the extra row is how truncation is detected without
    paying for a ``COUNT(*)``.

    Note the limit of this technique, which the README repeats: a cursor bounds what
    *we* materialize, not what PostgreSQL does. A query with a sort or hash aggregate is
    fully computed server-side before the first row is available.
    """
    async with db.read_transaction() as conn:
        # prepare() is the third independent guard against chained statements:
        # PostgreSQL itself answers "cannot insert multiple commands into a prepared
        # statement". It also hands us real column type names, which a bare cursor does
        # not expose.
        statement = await conn.prepare(sql)
        columns = _columns_from_attributes(statement)
        rows = await fetch_bounded(statement, params, limits.max_rows + 1)
        result = build_result(
            columns or _columns_from_rows(rows),
            rows,
            max_rows=limits.max_rows,
            max_bytes=limits.max_bytes,
            max_cell_chars=limits.max_cell_chars,
            over_fetched=len(rows) > limits.max_rows,
        )

    if log_sql:
        log.debug("query_executed", sql=truncate_sql(sql), row_count=result.row_count)
    return result


async def fetch_bounded(statement: Any, params: Sequence[Any], count: int) -> list[Any]:
    """Pull at most ``count`` rows through a server-side cursor, in one round trip.

    Iterates the cursor rather than awaiting it, and that choice is load-bearing. With
    the statement cache off (``PGBOUNCER_TRANSACTION_MODE``), ``prepare()`` uses the
    *unnamed* statement. If the result has a type asyncpg has not yet seen on this
    connection (an enum, a domain, an extension type), asyncpg runs its own
    type-introspection query on that same unnamed statement, overwriting ours, and
    marks ours "unprepared". The iterator's first batch goes through ``bind_execute``,
    which re-sends Parse for an unprepared statement. ``await statement.cursor()`` goes
    through ``bind``, which does not, so it bound the introspection query instead and
    failed with "bind message supplies 0 parameters, but prepared statement "" requires
    1" - on the first query per connection to touch such a type, and never on a retry.
    """
    rows: list[Any] = []
    async for record in statement.cursor(*params, prefetch=count):
        rows.append(record)
        if len(rows) >= count:
            # Stop here rather than let the iterator ask for another batch. The portal
            # left open is closed by the transaction ending.
            break
    return rows


async def execute_sql_statement(
    db: Database,
    sql: str,
    *,
    policy: SqlPolicy,
    limits: Limits,
    params: Sequence[Any] = (),
    log_sql: bool = False,
    statement_timeout_ms: int | None = None,
    api_schemas: tuple[str, ...] = (),
) -> QueryResult:
    """Validate and run arbitrary submitted SQL.

    The policy check happens before anything touches a connection, so refused SQL costs
    no database time at all. ``statement_timeout_ms`` applies to writes only and has
    already been checked against the administrator's maximum; reads keep the session
    timeout, because a long read holds back VACUUM.
    """
    statement = validate_statement(sql, policy)

    if statement.writes:
        return await _run_write(
            db,
            sql,
            statement,
            params=params,
            limits=limits,
            log_sql=log_sql,
            statement_timeout_ms=statement_timeout_ms,
            api_schemas=api_schemas,
        )

    return await run_read_query(db, sql, params=params, limits=limits, log_sql=log_sql)


def client_timeout_for(statement_timeout_ms: int | None, default: float) -> float:
    """asyncpg's own timeout for a call, kept above PostgreSQL's statement_timeout.

    PostgreSQL must give up first: its cancel leaves the connection usable, while an
    asyncpg-side timeout has to cancel from a new connection (see CLIENT_TIMEOUT_MARGIN).
    """
    if statement_timeout_ms is None:
        return default
    return max(default, statement_timeout_ms / 1000 + CLIENT_TIMEOUT_MARGIN_SECONDS)


async def _run_write(
    db: Database,
    sql: str,
    statement: ParsedStatement,
    *,
    params: Sequence[Any],
    limits: Limits,
    log_sql: bool,
    statement_timeout_ms: int | None = None,
    api_schemas: tuple[str, ...] = (),
) -> QueryResult:
    """Run a validated mutating statement on the write pool, atomically.

    One ``fetch()`` covers both shapes. A statement with a ``RETURNING`` clause reports
    output columns and yields rows; a plain ``INSERT`` reports no columns and yields an
    empty list. Either way the command tag from ``get_statusmsg()`` carries the affected
    row count, and we stay on the extended protocol throughout.

    A table created in a schema an HTTP API serves gets row level security in the same
    transaction (see ``app/db/exposure.py``).
    """
    timeout = client_timeout_for(statement_timeout_ms, db.client_timeout)
    async with db.write_transaction(statement_timeout_ms=statement_timeout_ms) as conn:
        existed = await exposure.relation_before(conn, statement)
        prepared = await conn.prepare(sql, timeout=timeout)
        columns = _columns_from_attributes(prepared)
        rows = await prepared.fetch(*params, timeout=timeout)
        status = prepared.get_statusmsg()
        notices = await exposure.secure_after_write(
            db, conn, statement, configured=api_schemas, existed_before=existed
        )

        if columns:
            result = build_result(
                columns,
                rows,
                max_rows=limits.max_rows,
                max_bytes=limits.max_bytes,
                max_cell_chars=limits.max_cell_chars,
                over_fetched=False,
            )
        else:
            result = QueryResult()

        # The command tag is authoritative for INSERT/UPDATE/DELETE. It is the only
        # source of the count when there is no RETURNING clause.
        result.affected_rows = parse_command_tag(status)
        if result.affected_rows is None and columns:
            result.affected_rows = len(rows)
        result.api_exposure = notices

    if log_sql:
        log.debug(
            "write_executed",
            kind=statement.kind.value,
            sql=truncate_sql(sql),
            affected_rows=result.affected_rows,
        )
    return result


async def explain(
    db: Database,
    sql: str,
    *,
    policy: SqlPolicy,
    analyze: bool = False,
    settings: Settings,
    dangerous_tools_enabled: bool | None = None,
) -> dict[str, Any]:
    """Return a structured query plan.

    The EXPLAIN prefix is **built here from a validated inner statement**, never accepted
    as part of the user's SQL. Two reasons, both practical:

    * It stops option smuggling. If the user supplied the whole string, ``EXPLAIN
      (ANALYZE) ...`` would execute the query while looking like a planning-only request,
      and there would be no reliable way to tell one from the other.
    * ``EXPLAIN ANALYZE`` **bypasses every output limit**, because the rows are consumed
      inside PostgreSQL and never sent to us. A ten-minute analytical query costs exactly
      as much to analyze as to run. Only ``statement_timeout`` bounds it, so it is gated
      behind ``ENABLE_DANGEROUS_TOOLS`` (or, for a platform caller, the connection's
      own dangerous-tools switch, passed as ``dangerous_tools_enabled``).
    """
    statement = validate_read_query(sql, policy)

    if dangerous_tools_enabled is None:
        dangerous_tools_enabled = settings.enable_dangerous_tools
    if analyze and not dangerous_tools_enabled:
        if policy.platform_managed:
            raise FeatureDisabledError(
                "EXPLAIN ANALYZE actually runs the query, so it is disabled unless "
                "dangerous tools are enabled for this database connection. An "
                "administrator can enable them in the Brandlocus dashboard; otherwise "
                "call explain_query for a plan that does not execute."
            )
        raise FeatureDisabledError(
            "EXPLAIN ANALYZE actually runs the query, so it is disabled by default. "
            "Set ENABLE_DANGEROUS_TOOLS=true to allow it, or call explain_query for a "
            "plan that does not execute."
        )

    if analyze:
        # TIMING OFF because per-node timing adds substantial overhead on queries with
        # many nodes; total execution time is still reported.
        options = "ANALYZE, BUFFERS, VERBOSE, COSTS, FORMAT JSON, TIMING OFF"
    else:
        options = "VERBOSE, COSTS, FORMAT JSON"

    plan_sql = f"EXPLAIN ({options}) {statement.sql}"

    # Even EXPLAIN ANALYZE runs in the read-only transaction, so PostgreSQL refuses to
    # analyze a write statement itself - a free extra layer behind the parser.
    async with db.read_transaction() as conn:
        raw = await conn.fetchval(plan_sql)

    plan = raw[0] if isinstance(raw, list) and raw else raw
    if not isinstance(plan, dict):
        return {"plan": plan, "analyzed": analyze}

    return summarize_plan(plan, analyzed=analyze)


def summarize_plan(plan: dict[str, Any], *, analyzed: bool) -> dict[str, Any]:
    """Flatten a PostgreSQL JSON plan into something an agent can reason about.

    A raw JSON plan is deeply nested and mostly noise. What actually answers "why is this
    slow?" is the node list with estimated-versus-actual rows, plus a handful of derived
    observations, so both are produced here.
    """
    root = plan.get("Plan", {})
    nodes: list[dict[str, Any]] = []
    _walk_plan(root, nodes, depth=0)

    summary: dict[str, Any] = {
        "analyzed": analyzed,
        "total_cost": root.get("Total Cost"),
        "planning_time_ms": plan.get("Planning Time"),
        "nodes": nodes,
    }
    if analyzed:
        summary["execution_time_ms"] = plan.get("Execution Time")
        summary["actual_total_time_ms"] = root.get("Actual Total Time")

    summary["observations"] = _plan_observations(nodes, analyzed=analyzed)
    return summary


def _walk_plan(node: dict[str, Any], out: list[dict[str, Any]], *, depth: int) -> None:
    entry: dict[str, Any] = {
        "depth": depth,
        "node_type": node.get("Node Type"),
        "relation": node.get("Relation Name"),
        "index": node.get("Index Name"),
        "estimated_rows": node.get("Plan Rows"),
        "estimated_cost": node.get("Total Cost"),
    }
    if node.get("Filter"):
        entry["filter"] = node["Filter"]
    if node.get("Index Cond"):
        entry["index_condition"] = node["Index Cond"]
    if node.get("Join Type"):
        entry["join_type"] = node["Join Type"]
    if node.get("Sort Key"):
        entry["sort_key"] = node["Sort Key"]

    if "Actual Rows" in node:
        entry["actual_rows"] = node["Actual Rows"]
        entry["actual_time_ms"] = node.get("Actual Total Time")
        entry["loops"] = node.get("Actual Loops")
    if node.get("Shared Read Blocks") is not None:
        entry["shared_blocks_read"] = node.get("Shared Read Blocks")
        entry["shared_blocks_hit"] = node.get("Shared Hit Blocks")
    if node.get("Sort Method"):
        entry["sort_method"] = node["Sort Method"]
        entry["sort_space_kb"] = node.get("Sort Space Used")

    out.append({k: v for k, v in entry.items() if v is not None})

    for child in node.get("Plans", []) or []:
        _walk_plan(child, out, depth=depth + 1)


def _plan_observations(nodes: list[dict[str, Any]], *, analyzed: bool) -> list[str]:
    """Derive the handful of findings that usually explain a slow query."""
    notes: list[str] = []

    for node in nodes:
        node_type = node.get("node_type") or ""

        if node_type == "Seq Scan":
            relation = node.get("relation") or "a table"
            cost = float(node.get("estimated_cost") or 0)
            estimated_rows = node.get("estimated_rows") or 0

            # Keyed on the scan's *cost*, not its output row count. A selective filter
            # over a large table returns one row while still reading every page, so
            # judging by output rows would miss the exact case worth reporting. Cost is
            # roughly proportional to pages read, so it measures the work actually done.
            # Below the threshold a sequential scan is genuinely the cheapest plan and
            # suggesting an index would be wrong.
            if node.get("filter") and cost >= _SEQ_SCAN_COST_THRESHOLD:
                notes.append(
                    f"Sequential scan on {relation} with a filter (estimated cost "
                    f"{cost:.0f}); an index on the filtered columns would avoid reading "
                    "every row."
                )
            elif estimated_rows > 100_000:
                notes.append(
                    f"Sequential scan on {relation} returning ~{estimated_rows} rows; "
                    "consider aggregating in SQL rather than returning raw rows."
                )

        if analyzed and "actual_rows" in node and node.get("estimated_rows"):
            actual = node["actual_rows"] or 0
            estimated = node["estimated_rows"] or 1
            ratio = max(actual, 1) / max(estimated, 1)
            # An order of magnitude either way usually means stale statistics, which
            # makes every downstream join choice suspect.
            if ratio > 10 or ratio < 0.1:
                notes.append(
                    f"{node_type} estimated {estimated} rows but produced {actual}; "
                    "planner statistics may be stale (consider ANALYZE on the table)."
                )

        if node.get("sort_method", "").startswith("external"):
            notes.append(
                f"Sort spilled to disk ({node.get('sort_space_kb')} kB); a larger work_mem "
                "or an index providing the sort order would avoid it."
            )

        if node_type == "Nested Loop" and analyzed and (node.get("loops") or 0) > 1_000:
            notes.append(
                f"Nested loop executed {node['loops']} times; a hash or merge join may be "
                "cheaper if the inner side is large."
            )

    if not notes:
        notes.append("No obvious plan problems found.")
    # Repeated identical findings across sibling nodes add nothing.
    return list(dict.fromkeys(notes))


def _columns_from_attributes(prepared: Any) -> list[tuple[str, str]]:
    """Read column names and PostgreSQL type names off a prepared statement.

    Preferred over inspecting returned values: it reports the declared type
    (``timestamptz``, ``int4[]``, ``numeric``) rather than whatever Python class the
    value happened to decode to, and it works for an empty result set, where value
    inspection has nothing to look at.
    """
    return [(attr.name, attr.type.name) for attr in prepared.get_attributes()]


def _columns_from_rows(rows: Sequence[Any]) -> list[tuple[str, str]]:
    """Fallback column recovery from returned records.

    Only reached when a statement exposes no attribute description. The type is the
    Python class name, which is less precise than the declared PostgreSQL type.
    """
    if not rows:
        return []
    first = rows[0]
    keys = (
        list(first.keys())
        if hasattr(first, "keys")
        else [f"column_{i}" for i in range(len(first))]
    )
    return [(str(key), _python_type_name(first[key])) for key in keys]


def _python_type_name(value: Any) -> str:
    if value is None:
        return "unknown"
    return type(value).__name__
