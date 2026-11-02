"""The resource guards must hold behind PgBouncer in transaction pooling mode.

The server sends ``statement_timeout``, ``lock_timeout``, ``work_mem`` and
``idle_in_transaction_session_timeout`` as startup parameters. PgBouncer accepts a
tracked startup parameter but re-applies it on a backend only if PostgreSQL reports it
back, and these are not reported - so without per-transaction re-application a query
behind the pooler ran with no statement timeout at all, silently. This is the same
failure mode the read-only guard is already verified against.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import asyncpg
import pytest

from app.db.pool import Database
from tests.integration.conftest import make_db_settings

pytestmark = pytest.mark.integration

STATEMENT_TIMEOUT_MS = 400


@pytest.fixture
async def pooled_db(pgbouncer_url: str) -> AsyncIterator[Database]:
    db = await Database.create(
        make_db_settings(
            pgbouncer_url,
            pgbouncer_transaction_mode=True,
            read_only=False,
            statement_timeout_ms=STATEMENT_TIMEOUT_MS,
            lock_timeout_ms=300,
            work_mem_kb=8_192,
        )
    )
    try:
        yield db
    finally:
        await db.close(timeout=5)


async def test_guards_are_in_force_inside_a_pooled_read_transaction(pooled_db: Database) -> None:
    async with pooled_db.read_transaction() as conn:
        assert await conn.fetchval("SELECT current_setting('statement_timeout')") == "400ms"
        assert await conn.fetchval("SELECT current_setting('lock_timeout')") == "300ms"
        assert await conn.fetchval("SELECT current_setting('work_mem')") == "8MB"
        assert await conn.fetchval("SELECT current_setting('transaction_read_only')") == "on"


async def test_guards_are_in_force_inside_a_pooled_write_transaction(pooled_db: Database) -> None:
    async with pooled_db.write_transaction() as conn:
        assert await conn.fetchval("SELECT current_setting('statement_timeout')") == "400ms"
        assert await conn.fetchval("SELECT current_setting('transaction_read_only')") == "off"


async def test_the_statement_timeout_actually_cancels_through_the_pooler(
    pooled_db: Database,
) -> None:
    # pg_sleep is refused by the SQL policy for user SQL; it is called directly here
    # because the subject under test is the database-side timeout, not the policy.
    with pytest.raises(asyncpg.QueryCanceledError):
        async with pooled_db.read_transaction() as conn:
            await conn.fetchval("SELECT pg_sleep(2)")


async def test_guards_do_not_leak_past_the_transaction(pgbouncer_url: str, pooled_db: Database) -> None:
    """``is_local`` scoping: another client landing on the same backend afterwards must
    see its own settings, not this server's."""
    async with pooled_db.read_transaction() as conn:
        await conn.fetchval("SELECT 1")

    other = await asyncpg.connect(pgbouncer_url, statement_cache_size=0)
    try:
        assert await other.fetchval("SELECT current_setting('statement_timeout')") == "0"
    finally:
        await other.close()
