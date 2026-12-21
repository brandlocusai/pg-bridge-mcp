"""Reviewed migrations end to end: propose, approve (as the dashboard does), apply.

The platform table lives in the test's own schema, so these run against any PostgreSQL;
"approval" is the same UPDATE the dashboard's API performs.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import asyncpg
import pytest

from app.config.settings import Capability
from app.context import Principal, ToolDeps, current_principal
from app.db.pool import Database
from app.exceptions import PostgresMCPError, StatementFailed
from app.platform.migrations import TABLE_DDL, MigrationStore
from app.tools.migrations import (
    apply_migration_impl,
    list_migrations_impl,
    propose_migration_impl,
)
from tests.integration.conftest import make_db_settings

pytestmark = pytest.mark.integration


@dataclass
class Env:
    db: Database
    deps: ToolDeps
    store: MigrationStore
    schema: str
    table: str
    url: str
    principal: Principal

    async def sql(self, query: str, *args: Any) -> Any:
        conn = await asyncpg.connect(self.url)
        try:
            return await conn.fetchval(query, *args)
        finally:
            await conn.close()

    async def approve(self, migration_id: str) -> None:
        """What the dashboard does when an administrator approves."""
        await self.sql(
            f"UPDATE {self.table} SET status = 'approved', approved_sha256 = sql_sha256, "
            "reviewed_at = now() WHERE id = $1",
            uuid.UUID(migration_id),
        )

    async def status(self, migration_id: str) -> str:
        return str(
            await self.sql(f"SELECT status FROM {self.table} WHERE id = $1", uuid.UUID(migration_id))
        )


@contextmanager
def acting_as(principal: Principal) -> Iterator[None]:
    token = current_principal.set(principal)
    try:
        yield
    finally:
        current_principal.reset(token)


@pytest.fixture
async def env(database_url: str, pg_schema: str) -> AsyncIterator[Env]:
    table = f"{pg_schema}.mcp_migrations"
    admin = await asyncpg.connect(database_url)
    try:
        await admin.execute(TABLE_DDL.format(table=table))
    finally:
        await admin.close()

    settings = make_db_settings(
        database_url,
        read_only=False,
        allowed_schemas=pg_schema,
        managed_backup_schema=f"{pg_schema}_bk",
    )
    db = await Database.create(settings)
    principal = Principal(
        kind="developer_token",
        token_id=str(uuid.uuid4()),
        user_id=str(uuid.uuid4()),
        connection_id=str(uuid.uuid4()),
        connection_slug="supabase-normal",
        read_only=False,
        allowed_schemas=(pg_schema,),
        api_exposed_schemas=(pg_schema,),
        allow_migrations=True,
    )
    deps = ToolDeps.from_settings(settings, frozenset({Capability.READ, Capability.WRITE}))
    environment = Env(db, deps, MigrationStore(database_url, table=table), pg_schema, table,
                      database_url, principal)
    with acting_as(principal):
        try:
            yield environment
        finally:
            await db.close(timeout=5)


def _migration(s: str) -> str:
    return f"""\
-- 20261102_order_digest.sql
create table {s}.order_digest (
  id bigint generated always as identity primary key,
  order_id bigint not null references {s}.orders (id) on delete cascade,
  body text not null default ''
);
create policy "digest: everyone reads" on {s}.order_digest for select to public using (true);
create or replace function {s}.digest_order() returns trigger
language plpgsql as $fn$
begin
  insert into {s}.order_digest (order_id, body) values (new.id, 'order ' || new.id || ';');
  return new;
end
$fn$;
create trigger digest_after_insert after insert on {s}.orders
  for each row execute function {s}.digest_order();
do $$ begin raise notice 'migrated'; end $$;
"""


async def _exists(env: Env, relation: str) -> bool:
    return bool(await env.sql("SELECT to_regclass($1) IS NOT NULL", relation))


async def test_propose_dry_runs_and_stores_but_changes_nothing(env: Env) -> None:
    s = env.schema
    proposed = await propose_migration_impl(
        env.db, env.deps, env.store, name="order digest", sql=_migration(s)
    )
    migration = proposed["migration"]
    assert migration["status"] == "pending"
    assert migration["statements"] == 5
    assert [st["statement"] for st in proposed["dry_run"]][:2] == [
        f"create table {s} order_digest",
        "create policy on " + s,
    ]
    # The table the dry run created got row level security, inside the dry run.
    assert proposed["dry_run"][0]["api_exposure"][0]["action"] == "row_level_security_enabled"
    assert "DO block" in " ".join(proposed["warnings"])
    assert not await _exists(env, f"{s}.order_digest")
    assert await env.status(migration["id"]) == "pending"


async def test_nothing_runs_before_approval(env: Env) -> None:
    proposed = await propose_migration_impl(
        env.db, env.deps, env.store, name="digest", sql=_migration(env.schema)
    )
    with pytest.raises(PostgresMCPError) as excinfo:
        await apply_migration_impl(
            env.db, env.deps, env.store, migration_id=proposed["migration"]["id"]
        )
    assert "waiting for an administrator" in excinfo.value.message
    assert not await _exists(env, f"{env.schema}.order_digest")


async def test_an_approved_migration_applies_once_exactly_as_approved(env: Env) -> None:
    s = env.schema
    proposed = await propose_migration_impl(
        env.db, env.deps, env.store, name="digest", sql=_migration(s)
    )
    mid = proposed["migration"]["id"]
    await env.approve(mid)

    applied = await apply_migration_impl(env.db, env.deps, env.store, migration_id=mid)
    assert applied["committed"] is True
    assert applied["migration"]["status"] == "applied"
    assert await env.status(mid) == "applied"

    # Everything the file declared exists, including what the SQL guard alone refuses.
    assert await _exists(env, f"{s}.order_digest")
    assert await env.sql("SELECT count(*) FROM pg_policies WHERE schemaname = $1", s) == 1
    assert await env.sql(
        "SELECT count(*) FROM pg_trigger WHERE tgname = 'digest_after_insert'"
    ) == 1
    # ...and the trigger it created works.
    await env.sql(f"INSERT INTO {s}.orders (customer_id, total) VALUES (1, 5)")
    assert await env.sql(f"SELECT count(*) FROM {s}.order_digest") == 1

    with pytest.raises(PostgresMCPError) as excinfo:
        await apply_migration_impl(env.db, env.deps, env.store, migration_id=mid)
    assert "already been applied" in excinfo.value.message


async def test_a_connection_that_skips_review_approves_at_proposal(env: Env) -> None:
    import dataclasses

    s = env.schema
    auto = dataclasses.replace(env.principal, auto_approve_migrations=True)
    with acting_as(auto):
        proposed = await propose_migration_impl(
            env.db, env.deps, env.store, name="digest", sql=_migration(s)
        )
        mid = proposed["migration"]["id"]
        assert proposed["migration"]["status"] == "approved"
        assert "skips admin review" in proposed["next"]
        # The dry run still ran and still changed nothing.
        assert proposed["dry_run"]
        assert not await _exists(env, f"{s}.order_digest")
        # Bound to its own text, with no reviewer, as the dashboard shows it.
        auto_approved = await env.sql(
            "SELECT approved_sha256 = sql_sha256 AND reviewed_by IS NULL "
            "AND reviewed_at IS NOT NULL AND review_note LIKE 'Auto-approved%' "
            f"FROM {env.table} WHERE id = $1",
            uuid.UUID(mid),
        )
        assert auto_approved is True

        applied = await apply_migration_impl(env.db, env.deps, env.store, migration_id=mid)
    assert applied["migration"]["status"] == "applied"
    assert await _exists(env, f"{s}.order_digest")


async def test_text_changed_after_approval_is_never_run(env: Env) -> None:
    s = env.schema
    proposed = await propose_migration_impl(
        env.db, env.deps, env.store, name="digest", sql=_migration(s)
    )
    mid = proposed["migration"]["id"]
    await env.approve(mid)
    # Someone edits the stored text after the review.
    await env.sql(
        f"UPDATE {env.table} SET sql = sql || 'drop table {s}.customers cascade;' WHERE id = $1",
        uuid.UUID(mid),
    )

    with pytest.raises(PostgresMCPError) as excinfo:
        await apply_migration_impl(env.db, env.deps, env.store, migration_id=mid)
    assert "no longer matches" in excinfo.value.message
    assert await env.status(mid) == "failed"
    assert await _exists(env, f"{s}.customers")
    assert not await _exists(env, f"{s}.order_digest")


async def test_a_failure_at_apply_time_rolls_back_every_statement(env: Env) -> None:
    s = env.schema
    sql = f"create table {s}.first_step (a int);\ncreate table {s}.second_step (a int);\n"
    proposed = await propose_migration_impl(env.db, env.deps, env.store, name="two", sql=sql)
    mid = proposed["migration"]["id"]
    await env.approve(mid)
    # The database moved on between review and apply.
    await env.sql(f"CREATE TABLE {s}.second_step (a int)")

    with pytest.raises(StatementFailed) as excinfo:
        await apply_migration_impl(env.db, env.deps, env.store, migration_id=mid)
    assert excinfo.value.index == 2
    assert not await _exists(env, f"{s}.first_step")
    assert await env.status(mid) == "failed"
    result = await env.sql(f"SELECT result FROM {env.table} WHERE id = $1", uuid.UUID(mid))
    assert '"failed_statement": 2' in result and "DuplicateTableError" in result


async def test_refused_or_broken_files_are_never_stored(env: Env) -> None:
    s = env.schema
    with pytest.raises(PostgresMCPError) as refused:
        await propose_migration_impl(
            env.db,
            env.deps,
            env.store,
            name="grants",
            sql=f"create table {s}.x (a int);\ngrant select on {s}.x to public;",
        )
    assert "statement 2" in refused.value.message

    with pytest.raises(StatementFailed):
        await propose_migration_impl(
            env.db, env.deps, env.store, name="broken", sql=f"alter table {s}.missing add b int;"
        )

    assert (await list_migrations_impl(env.deps, env.store))["count"] == 0


async def test_a_connection_without_the_switch_cannot_use_them(env: Env) -> None:
    import dataclasses

    off = dataclasses.replace(env.principal, allow_migrations=False)
    with acting_as(off), pytest.raises(PostgresMCPError) as excinfo:
        await propose_migration_impl(
            env.db, env.deps, env.store, name="x", sql=f"create table {env.schema}.x (a int)"
        )
    assert excinfo.value.code == "feature_disabled"

    read_only = dataclasses.replace(env.principal, read_only=True)
    with acting_as(read_only), pytest.raises(PostgresMCPError):
        await list_migrations_impl(env.deps, env.store)
