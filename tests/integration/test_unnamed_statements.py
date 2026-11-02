"""Regression: "bind message supplies 0 parameters, but prepared statement "" requires 1".

Reported from a production session as an intermittent ``connection_failure`` on valid
SELECTs with no ``$`` placeholders. The cause was deterministic: with the asyncpg
statement cache off (``PGBOUNCER_TRANSACTION_MODE=true``) a prepared statement is the
*unnamed* one, and the first query on a connection to return a type asyncpg had not seen
(an enum, here ``order_status``) made asyncpg run its type-introspection query - which
takes one parameter - on that same unnamed statement. The server-side cursor then bound
the introspection query instead of ours. A retry on the same connection succeeded,
because the type was cached by then, which is what made it look intermittent.

The four shapes are the ones from the report, rebuilt on the fixture schema. Every test
opens its own ``Database``, so each query is the first on a brand-new connection: the
exact condition under which the bug fired. No pooler is needed to reproduce it; the
PgBouncer variants prove the fix also holds when backends are shared between clients.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest

from app.db.execute import Limits, execute_sql_statement, run_read_query
from app.db.pool import Database
from app.sql.policy import SqlPolicy
from tests.integration.conftest import make_db_settings

pytestmark = pytest.mark.integration

LIMITS = Limits(max_rows=100, max_bytes=1_048_576, max_cell_chars=4_096)

# Every shape returns the enum column, so every one needs type introspection the first
# time it runs on a connection.
SHAPES: dict[str, str] = {
    "inline_limit": (
        "SELECT id, status, placed_at FROM {s}.orders ORDER BY placed_at DESC LIMIT 10"
    ),
    "select_star": "select * from {s}.orders",
    "lateral_jsonb_object_keys_aggregate": (
        "SELECT o.status, k, count(*) AS n FROM {s}.orders o "
        "JOIN {s}.customers c ON c.id = o.customer_id "
        "LEFT JOIN LATERAL jsonb_object_keys(c.metadata) k ON true GROUP BY 1, 2"
    ),
    "group_by_ilike_percent": (
        "SELECT status, count(*) AS n FROM {s}.orders "
        "WHERE coalesce(note, '') ILIKE '%late%' OR status::text ILIKE '%p%' "
        "GROUP BY status"
    ),
}


def _policy(schema: str) -> SqlPolicy:
    return SqlPolicy(read_only=True, allowed_schemas=(schema,))


async def _expected_rows(database_url: str, sql: str) -> int:
    """Row count from a plain asyncpg connection, the reference the server must match."""
    conn = await asyncpg.connect(database_url)
    try:
        return len(await conn.fetch(sql))
    finally:
        await conn.close()


@pytest.fixture
async def open_db() -> AsyncIterator[Any]:
    """Open ``Database`` instances on demand and close every one afterwards."""
    opened: list[Database] = []

    async def _open(url: str, **overrides: object) -> Database:
        db = await Database.create(make_db_settings(url, **overrides))
        opened.append(db)
        return db

    try:
        yield _open
    finally:
        for db in opened:
            await db.close(timeout=5)


@pytest.mark.parametrize("statement_cache", ["off", "on"])
@pytest.mark.parametrize("shape", sorted(SHAPES))
async def test_reported_shapes_succeed_on_a_fresh_connection(
    database_url: str, pg_schema: str, open_db: Any, shape: str, statement_cache: str
) -> None:
    db = await open_db(database_url, pgbouncer_transaction_mode=statement_cache == "off")
    sql = SHAPES[shape].format(s=pg_schema)

    result = await execute_sql_statement(db, sql, policy=_policy(pg_schema), limits=LIMITS)

    assert result.row_count == await _expected_rows(database_url, sql)
    assert "status" in [column["name"] for column in result.to_dict()["columns"]]


async def test_a_new_type_on_every_pooled_connection_at_once(
    database_url: str, pg_schema: str, open_db: Any
) -> None:
    """Concurrent first-use of the enum across several fresh pooled connections.

    Before the fix each new connection failed its first such query, so a burst of
    parallel tool calls failed in proportion to how many connections the pool opened.
    """
    db = await open_db(
        database_url,
        pgbouncer_transaction_mode=True,
        database_pool_max_size=4,
        max_concurrent_requests=4,
    )
    sqls = [SHAPES[name].format(s=pg_schema) for name in sorted(SHAPES)] * 3

    results = await asyncio.gather(
        *(execute_sql_statement(db, sql, policy=_policy(pg_schema), limits=LIMITS)
          for sql in sqls)
    )

    assert len(results) == len(sqls)
    assert db.stats()["read"]["size"] > 1, "the burst should have opened several connections"


# --- through PgBouncer in transaction mode ---------------------------------------------


@pytest.mark.parametrize("shape", sorted(SHAPES))
async def test_reported_shapes_through_pgbouncer_transaction_mode(
    database_url: str, pgbouncer_url: str, pg_schema: str, open_db: Any, shape: str
) -> None:
    db = await open_db(pgbouncer_url, pgbouncer_transaction_mode=True)
    sql = SHAPES[shape].format(s=pg_schema)

    result = await execute_sql_statement(db, sql, policy=_policy(pg_schema), limits=LIMITS)

    assert result.row_count == await _expected_rows(database_url, sql)


async def test_mixed_parameterized_traffic_shares_pgbouncer_backends(
    pgbouncer_url: str, pg_schema: str, open_db: Any
) -> None:
    """Hypotheses (c) and (d) from the report, exercised directly.

    Four client connections share PgBouncer's two server connections, and the traffic
    alternates zero-parameter queries with one-parameter ones (the shape read_table
    generates, ``LIMIT $1``). If one client's unnamed statement could ever be bound by
    another, or a pooled connection were shared between concurrent calls, this is where
    a parameter-count mismatch would surface.
    """
    db = await open_db(
        pgbouncer_url,
        pgbouncer_transaction_mode=True,
        database_pool_max_size=4,
        max_concurrent_requests=4,
    )
    zero_params = SHAPES["select_star"].format(s=pg_schema)
    one_param = f"SELECT id, status FROM {pg_schema}.orders ORDER BY id LIMIT $1"

    async def call(index: int) -> int:
        if index % 2:
            result = await run_read_query(db, one_param, params=(2,), limits=LIMITS)
            assert result.row_count <= 2
        else:
            result = await run_read_query(db, zero_params, limits=LIMITS)
        return result.row_count

    counts = await asyncio.gather(*(call(i) for i in range(40)))

    assert len(counts) == 40
