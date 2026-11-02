"""PostgreSQL's own refusal of writes on the read pool.

This is the file that validates the server's central security claim. Every other layer —
the ``READ_ONLY`` flag, the sqlglot classifier — is our own code and could be wrong or
bypassed. What is tested here is that even if all of it were bypassed, the database
itself refuses the write. A mock cannot prove that; only a real server can.

SQLSTATE 25006 is ``read_only_sql_transaction``.
"""

from __future__ import annotations

import asyncpg
import pytest

from app.db.pool import SQLSTATE_INSUFFICIENT_PRIVILEGE, SQLSTATE_READ_ONLY, Database
from app.exceptions import ReadOnlyViolationError

pytestmark = [pytest.mark.integration, pytest.mark.security]

REFUSED_SQLSTATES = (SQLSTATE_READ_ONLY, SQLSTATE_INSUFFICIENT_PRIVILEGE)


async def test_the_read_pool_reports_its_guard_as_verified(read_only_db: Database) -> None:
    """The startup self-test must have actually run and passed.

    It attempts a write and requires 25006. If a connection pooler had silently dropped
    ``default_transaction_read_only`` — PgBouncer in transaction mode does exactly that
    for untracked startup parameters — this flag would be false and readiness would stay
    red instead of the server quietly losing the control.
    """
    assert read_only_db.connected
    assert read_only_db.read_only_verified is True


async def test_transaction_read_only_is_actually_on(read_only_db: Database) -> None:
    async with read_only_db.read_transaction() as conn:
        assert await conn.fetchval("SELECT current_setting('transaction_read_only')") == "on"


@pytest.mark.parametrize(
    ("label", "sql"),
    [
        ("insert", "INSERT INTO {schema}.customers (email, full_name) VALUES ('x@y.z', 'X')"),
        ("update", "UPDATE {schema}.customers SET full_name = 'Y'"),
        ("delete", "DELETE FROM {schema}.customers"),
        ("create table", "CREATE TABLE {schema}.new_table (a int)"),
        ("create temp table", "CREATE TEMP TABLE tmp_table (a int)"),
        ("drop table", "DROP TABLE {schema}.customers"),
        ("alter table", "ALTER TABLE {schema}.customers ADD COLUMN extra int"),
        ("truncate", "TRUNCATE {schema}.order_items"),
        ("comment", "COMMENT ON TABLE {schema}.customers IS 'nope'"),
        # A SELECT root that writes: the case a root-node check would let through.
        (
            "data-modifying CTE",
            "WITH x AS (INSERT INTO {schema}.customers (email, full_name) "
            "VALUES ('a@b.c', 'A') RETURNING id) SELECT * FROM x",
        ),
        # SELECT ... INTO creates a table.
        ("select into", "SELECT * INTO {schema}.copy_of_customers FROM {schema}.customers"),
    ],
)
async def test_postgres_itself_refuses_every_write_shape(
    read_only_db: Database, pg_schema: str, label: str, sql: str
) -> None:
    """Run directly on a pooled connection, bypassing the SQL policy layer entirely.

    That is the point: this asserts the *database* refuses these, not that our classifier
    does. Both matter, and they are independent.
    """
    statement = sql.format(schema=pg_schema)

    with pytest.raises(asyncpg.PostgresError) as excinfo:
        async with read_only_db.read_transaction() as conn:
            await conn.fetch(statement)

    assert excinfo.value.sqlstate in REFUSED_SQLSTATES, (
        f"{label} was refused with SQLSTATE {excinfo.value.sqlstate}, "
        f"expected one of {REFUSED_SQLSTATES}"
    )


async def test_reads_still_work_on_the_read_pool(
    read_only_db: Database, pg_schema: str
) -> None:
    """The guard must not be so blunt that it breaks the server's actual purpose."""
    async with read_only_db.read_transaction() as conn:
        count = await conn.fetchval(f'SELECT count(*) FROM "{pg_schema}".customers')
    assert count == 3


async def test_a_read_only_server_has_no_write_pool(read_only_db: Database) -> None:
    """Structural, not just behavioural: with READ_ONLY=true there is no connection
    anywhere in the process that could write."""
    assert "write" not in read_only_db.stats()

    # A deterministic refusal, so read_only_violation (retryable: false) rather than a
    # connection failure an agent would be told to retry.
    with pytest.raises(ReadOnlyViolationError, match="read-only"):
        async with read_only_db.write_transaction():
            pass


async def test_a_writable_server_has_separate_read_and_write_pools(
    writable_db: Database, pg_schema: str
) -> None:
    """Two pools, so the SELECT path stays structurally incapable of writing even on a
    server where writes are enabled.

    It also means a runaway analytics query cannot starve the CRUD path of connections.
    """
    stats = writable_db.stats()
    assert set(stats) == {"read", "write"}

    # The write pool writes.
    async with writable_db.write_transaction() as conn:
        await conn.fetch(
            f'INSERT INTO "{pg_schema}".customers (email, full_name) VALUES ($1, $2)',
            "new@example.com",
            "New Person",
        )

    # The read pool, on the very same server, still cannot.
    with pytest.raises(asyncpg.PostgresError) as excinfo:
        async with writable_db.read_transaction() as conn:
            await conn.fetch(f'DELETE FROM "{pg_schema}".customers')
    assert excinfo.value.sqlstate in REFUSED_SQLSTATES


async def test_writes_are_atomic_per_transaction(
    writable_db: Database, pg_schema: str
) -> None:
    """An exception inside ``write_transaction`` must roll everything back.

    Every tool is one transaction, so a partially-applied multi-row insert would be a
    silent data-integrity bug.
    """
    with pytest.raises(asyncpg.PostgresError):
        async with writable_db.write_transaction() as conn:
            await conn.fetch(
                f'INSERT INTO "{pg_schema}".customers (email, full_name) VALUES ($1, $2)',
                "rollback@example.com",
                "Should Vanish",
            )
            # Violates the unique constraint on email, aborting the transaction.
            await conn.fetch(
                f'INSERT INTO "{pg_schema}".customers (email, full_name) VALUES ($1, $2)',
                "rollback@example.com",
                "Duplicate",
            )

    async with writable_db.read_transaction() as conn:
        remaining = await conn.fetchval(
            f'SELECT count(*) FROM "{pg_schema}".customers WHERE email = $1',
            "rollback@example.com",
        )
    assert remaining == 0


async def test_statement_timeout_cancels_a_long_query(database_url: str) -> None:
    """The runaway-query guard, with SQLSTATE 57014 (``query_canceled``).

    Read-only mode does nothing about resource exhaustion — a cartesian join or
    ``generate_series(1, 1e12)`` is a perfectly legal read — so this is the layer that
    stops one.
    """
    from tests.integration.conftest import make_db_settings

    settings = make_db_settings(
        database_url,
        statement_timeout_ms=300,
        query_timeout_seconds=10,
    )
    db = await Database.create(settings)
    try:
        with pytest.raises(asyncpg.QueryCanceledError) as excinfo:
            async with db.read_transaction() as conn:
                await conn.fetch("SELECT pg_sleep(5)")
        assert excinfo.value.sqlstate == "57014"
    finally:
        await db.close(timeout=5)


async def test_session_guards_are_applied_to_every_connection(
    read_only_db: Database,
) -> None:
    """The resource limits are startup parameters, so they cannot be missed by a code
    path that forgets to set them."""
    async with read_only_db.read_transaction() as conn:
        assert await conn.fetchval("SELECT current_setting('statement_timeout')") != "0"
        assert await conn.fetchval("SELECT current_setting('lock_timeout')") != "0"
        assert (
            await conn.fetchval("SELECT current_setting('idle_in_transaction_session_timeout')")
            != "0"
        )
        # UTC, so timestamptz rendering does not depend on the server's local timezone.
        assert await conn.fetchval("SELECT current_setting('TimeZone')") == "UTC"
        assert await conn.fetchval("SELECT current_setting('application_name')") == "postgres-mcp"


async def test_healthcheck_succeeds_against_a_live_database(read_only_db: Database) -> None:
    await read_only_db.healthcheck(timeout=2)


async def test_unreachable_database_does_not_prevent_startup() -> None:
    """The server must come up even when the external database is down.

    If pool creation were fatal, a brief database outage would leave a container that
    never starts, ``/health`` never answering, and recovery requiring a redeploy. Instead
    it starts, reports not-ready, and reconnects on its own.
    """
    from tests.conftest import make_settings

    settings = make_settings(
        database_url="postgresql://nobody:nothing@127.0.0.1:1/nonexistent",
    )
    db = await Database.create(settings)
    try:
        assert db.connected is False
        assert db.connect_error is not None
        # The reason must be coarse: /health/ready is unauthenticated and publishes it.
        assert "nothing" not in db.connect_error
        assert "nobody" not in db.connect_error
    finally:
        await db.close(timeout=2)
