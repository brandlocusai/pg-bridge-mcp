"""Fixtures for tests that need a live PostgreSQL.

Gated on ``TEST_DATABASE_URL``. When it is unset the whole directory skips with a message
saying what to set, so ``pytest`` works out of the box on a machine with no database and
CI without one still passes.

Set ``REQUIRE_DB=1`` to turn those skips into failures. Without it, a broken CI database
would make the integration suite silently vanish rather than fail — the worst outcome,
because the safety properties these tests cover are the ones a mock cannot prove.

Isolation is **per-test schema**, not a rollback-per-test transaction. Catalog
introspection is inherently cross-connection (the tools open their own pooled connection
per call), so data written inside an outer test transaction would be invisible to them.
Each test gets ``CREATE SCHEMA test_<uuid>``, loads the fixture, and drops it afterwards,
which also makes the suite safe to run against a shared database.
"""

from __future__ import annotations

import os
import pathlib
import uuid
from collections.abc import AsyncIterator

import asyncpg
import pytest

from app.config.settings import Settings
from app.db.pool import Database
from tests.conftest import TEST_SECRET

FIXTURE_SQL = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "schema.sql"

SKIP_REASON = (
    "TEST_DATABASE_URL is not set, so integration tests are skipped. To run them, start "
    "a throwaway PostgreSQL:\n"
    "  docker run -d --rm --name pgmcp-test -e POSTGRES_PASSWORD=pw -p 55432:5432 postgres:18-alpine\n"
    "then:\n"
    "  TEST_DATABASE_URL=postgresql://postgres:pw@127.0.0.1:55432/postgres pytest tests/integration"
)


def _database_url() -> str | None:
    return os.getenv("TEST_DATABASE_URL") or None


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Skip (or fail) this directory's tests when no database is configured.

    A subdirectory ``conftest`` still receives the *entire* collected item list, not just
    the items below it — so items must be filtered by path here. Without that filter this
    hook would skip the whole suite, including the several hundred tests that need no
    database at all.
    """
    if _database_url():
        return

    if os.getenv("REQUIRE_DB"):
        # In CI a missing database must be loud: silently skipping would mean the
        # read-only enforcement tests stop running and nobody notices. UsageError rather
        # than pytest.fail(), because failing inside a collection hook is reported as an
        # INTERNALERROR instead of a readable message.
        raise pytest.UsageError(
            f"REQUIRE_DB is set but no database is configured.\n{SKIP_REASON}"
        )

    integration_dir = pathlib.Path(__file__).parent
    marker = pytest.mark.skip(reason=SKIP_REASON)
    for item in items:
        item_path = getattr(item, "path", None)
        if item_path is not None and integration_dir in pathlib.Path(item_path).parents:
            item.add_marker(marker)


@pytest.fixture(scope="session")
def database_url() -> str:
    url = _database_url()
    if url is None:  # pragma: no cover - collection already skipped
        pytest.skip(SKIP_REASON)
    return url


@pytest.fixture(scope="session")
def pgbouncer_url(database_url: str) -> str:
    """A PgBouncer in transaction pooling mode in front of the same database.

    Separate from ``TEST_DATABASE_URL`` because most environments have no pooler; the
    tests that need one skip without it, unless ``REQUIRE_PGBOUNCER=1`` makes that a
    failure. ``tests/infra/docker-compose.yml`` starts a matching PgBouncer.
    """
    url = os.getenv("TEST_PGBOUNCER_URL") or None
    if url is None:
        message = (
            "TEST_PGBOUNCER_URL is not set, so the transaction-pooler tests are skipped. "
            "Start one with: docker compose -f tests/infra/docker-compose.yml up -d --wait"
        )
        if os.getenv("REQUIRE_PGBOUNCER"):
            pytest.fail(message)
        pytest.skip(message)
    return url


@pytest.fixture
async def pg_schema(database_url: str) -> AsyncIterator[str]:
    """Create a uniquely-named schema, load the fixture into it, drop it afterwards.

    A fresh schema per test rather than a shared one, so tests cannot see each other's
    writes and a failure mid-test cannot leave state behind for the next one.
    """
    schema = f"test_{uuid.uuid4().hex[:12]}"
    sql = FIXTURE_SQL.read_text(encoding="utf-8")

    connection = await asyncpg.connect(database_url)
    try:
        await connection.execute(f'CREATE SCHEMA "{schema}"')
        # The fixture creates unqualified objects, so search_path decides where they
        # land. This is what lets one file serve every test's private schema.
        await connection.execute(f'SET search_path = "{schema}"')
        await connection.execute(sql)
    finally:
        await connection.close()

    try:
        yield schema
    finally:
        cleanup = await asyncpg.connect(database_url)
        try:
            await cleanup.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        finally:
            await cleanup.close()


def make_db_settings(database_url: str, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_url": database_url,
        "mcp_secret": TEST_SECRET,
        # Small pools: these tests are sequential, and a small pool makes an accidental
        # connection leak show up as an acquire timeout rather than passing unnoticed.
        "database_pool_min_size": 0,
        "database_pool_max_size": 4,
        "max_concurrent_requests": 4,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


@pytest.fixture
async def read_only_db(database_url: str) -> AsyncIterator[Database]:
    """A read-only ``Database``, function-scoped.

    Function-scoped on purpose: pytest-asyncio 1.4 creates a fresh event loop per test,
    and a session-scoped pool bound to an earlier loop raises "attached to a different
    loop" the moment a later test touches it. Opening a pool costs a few milliseconds,
    so there is nothing to gain from sharing one.
    """
    settings = make_db_settings(database_url, read_only=True)
    db = await Database.create(settings)
    try:
        yield db
    finally:
        await db.close(timeout=5)


@pytest.fixture
async def writable_db(database_url: str) -> AsyncIterator[Database]:
    settings = make_db_settings(database_url, read_only=False)
    db = await Database.create(settings)
    try:
        yield db
    finally:
        await db.close(timeout=5)
