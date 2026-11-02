"""Safe writes against a real database: transactions, dry runs, backups, API exposure.

Rebuilds what the production session needed and could not do: delete rows and their
dependants with a backup first, preview the counts, and not leave new tables readable by
the public API roles. The test schema is set up the way Supabase sets up ``public``:
``anon``/``authenticated``/``service_role`` exist, have USAGE on it, and default
privileges grant them every new table.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import asyncpg
import pytest

from app.config.settings import enabled_capabilities
from app.context import ToolDeps
from app.db.pool import Database
from app.exceptions import PostgresMCPError, StatementFailed
from app.tools import backups as backup_tools
from app.tools import crud
from app.tools.query import ColumnFilter, execute_sql_impl
from app.tools.transaction import execute_transaction_impl
from tests.integration.conftest import make_db_settings

pytestmark = pytest.mark.integration

API_ROLES = ("anon", "authenticated", "service_role")


@dataclass
class Env:
    db: Database
    deps: ToolDeps
    schema: str
    backup_schema: str
    url: str

    async def scalar(self, sql: str, *args: Any) -> Any:
        conn = await asyncpg.connect(self.url)
        try:
            return await conn.fetchval(sql, *args)
        finally:
            await conn.close()


async def _supabase_style(database_url: str, schema: str) -> None:
    conn = await asyncpg.connect(database_url)
    try:
        for role in API_ROLES:
            await conn.execute(
                f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') "
                f"THEN CREATE ROLE {role} NOLOGIN; END IF; END $$"
            )
        await conn.execute(f'GRANT USAGE ON SCHEMA "{schema}" TO anon, authenticated')
        await conn.execute(
            f'ALTER DEFAULT PRIVILEGES IN SCHEMA "{schema}" '
            "GRANT ALL ON TABLES TO anon, authenticated, service_role"
        )
    finally:
        await conn.close()


async def _make_env(url: str, database_url: str, schema: str, **overrides: Any) -> Env:
    values: dict[str, Any] = {
        "read_only": False,
        "allow_ddl": True,
        "enable_dangerous_tools": True,
        "allowed_schemas": schema,
        "api_exposed_schemas": schema,
        "managed_backup_schema": f"{schema}_bk",
        "max_statement_timeout_ms": 20_000,
    }
    values.update(overrides)
    settings = make_db_settings(url, **values)
    db = await Database.create(settings)
    deps = ToolDeps.from_settings(settings, enabled_capabilities(settings))
    return Env(db, deps, schema, settings.managed_backup_schema, database_url)


@pytest.fixture
async def env(database_url: str, pg_schema: str) -> AsyncIterator[Env]:
    await _supabase_style(database_url, pg_schema)
    environment = await _make_env(database_url, database_url, pg_schema)
    try:
        yield environment
    finally:
        await environment.db.close(timeout=5)
        conn = await asyncpg.connect(database_url)
        try:
            await conn.execute(f'DROP SCHEMA IF EXISTS "{environment.backup_schema}" CASCADE')
        finally:
            await conn.close()


async def _counts(env: Env) -> tuple[int, int, int]:
    s = env.schema
    return (
        await env.scalar(f'SELECT count(*) FROM "{s}".customers'),
        await env.scalar(f'SELECT count(*) FROM "{s}".orders'),
        await env.scalar(f'SELECT count(*) FROM "{s}".order_items'),
    )


# --- execute_transaction ---------------------------------------------------------------


async def test_dry_run_reports_real_counts_and_changes_nothing(env: Env) -> None:
    s = env.schema
    statements = [
        f"DELETE FROM {s}.order_items WHERE order_id IN (SELECT id FROM {s}.orders WHERE customer_id = 1)",
        f"DELETE FROM {s}.orders WHERE customer_id = 1",
        f"UPDATE {s}.orders SET note = 'checked' WHERE status = 'pending'",
    ]
    before = await _counts(env)

    preview = await execute_transaction_impl(env.db, env.deps, statements=statements, dry_run=True)

    assert preview["dry_run"] is True and preview["committed"] is False
    assert [o["affected_rows"] for o in preview["statements"]] == [3, 2, 1]
    assert preview["affected_rows"] == 6
    assert await _counts(env) == before

    # Deleting from orders cascades into order_items: said before it happens.
    fks = preview["statements"][1]["foreign_keys"]
    assert {(f["table"], f["on_delete"]) for f in fks} == {(f"{s}.order_items", "CASCADE")}
    # The BEFORE UPDATE trigger on orders is named for the UPDATE, not for the DELETEs.
    assert [t["name"] for t in preview["statements"][2]["triggers"]] == ["orders_set_shipped_at"]
    assert "triggers" not in preview["statements"][1]

    committed = await execute_transaction_impl(env.db, env.deps, statements=statements)
    assert committed["committed"] is True
    assert [o["affected_rows"] for o in committed["statements"]] == [3, 2, 1]
    assert await _counts(env) == (before[0], before[1] - 2, before[2] - 3)


async def test_a_failing_statement_rolls_back_everything_before_it(env: Env) -> None:
    s = env.schema
    with pytest.raises(StatementFailed) as excinfo:
        await execute_transaction_impl(
            env.db,
            env.deps,
            statements=[
                f"DELETE FROM {s}.order_items",
                f"INSERT INTO {s}.orders (customer_id, total) VALUES (999, 1)",  # FK fails
            ],
        )
    assert excinfo.value.index == 2
    assert isinstance(excinfo.value.original, asyncpg.ForeignKeyViolationError)
    assert await env.scalar(f'SELECT count(*) FROM "{s}".order_items') == 4


async def test_every_statement_is_checked_before_any_runs(env: Env) -> None:
    s = env.schema
    with pytest.raises(StatementFailed) as excinfo:
        await execute_transaction_impl(
            env.db,
            env.deps,
            statements=[f"DELETE FROM {s}.order_items", f"GRANT SELECT ON {s}.orders TO anon"],
        )
    assert excinfo.value.index == 2
    assert isinstance(excinfo.value.original, PostgresMCPError)
    assert excinfo.value.original.code == "dangerous_statement"
    assert await env.scalar(f'SELECT count(*) FROM "{s}".order_items') == 4


async def test_returning_reports_every_row_but_returns_a_sample(env: Env) -> None:
    s = env.schema
    result = await execute_transaction_impl(
        env.db,
        env.deps,
        statements=[f"UPDATE {s}.big_numbers SET label = label || '!' RETURNING id"],
        dry_run=True,
        max_rows_per_statement=3,
    )
    only = result["statements"][0]
    assert only["affected_rows"] == 5000
    assert len(only["rows"]) == 3
    assert only["truncated"] is True


async def test_transaction_control_is_refused(env: Env) -> None:
    for sql in ("COMMIT", "ROLLBACK", "BEGIN", "SAVEPOINT a"):
        with pytest.raises(StatementFailed):
            await execute_transaction_impl(env.db, env.deps, statements=[sql])


# --- per-call statement timeout ---------------------------------------------------------


async def test_a_call_may_lower_its_timeout(env: Env) -> None:
    with pytest.raises(StatementFailed) as excinfo:
        await execute_transaction_impl(
            env.db,
            env.deps,
            statements=["SELECT count(*) FROM generate_series(1, 200000000)"],
            statement_timeout_ms=200,
        )
    assert isinstance(excinfo.value.original, asyncpg.QueryCanceledError)


async def test_a_call_may_not_exceed_the_administrators_maximum(env: Env) -> None:
    with pytest.raises(PostgresMCPError) as excinfo:
        await execute_transaction_impl(
            env.db, env.deps, statements=["SELECT 1"], statement_timeout_ms=60_000
        )
    assert excinfo.value.code == "invalid_argument"
    assert "20000" in excinfo.value.message


# --- API exposure (Supabase) -------------------------------------------------------------


async def _rls(env: Env, table: str) -> bool:
    return bool(
        await env.scalar(
            "SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass($1)",
            f'"{env.schema}"."{table}"',
        )
    )


async def test_a_new_table_in_an_api_schema_gets_row_level_security(env: Env) -> None:
    """The session created public._backup_* tables that anon could read via the API."""
    s = env.schema
    result = await execute_sql_impl(
        env.db, env.deps, sql=f"CREATE TABLE {s}._backup_alerts (LIKE {s}.orders)"
    )

    notice = result["api_exposure"][0]
    assert notice["action"] == "row_level_security_enabled"
    assert await _rls(env, "_backup_alerts")
    # The default privileges still granted it; RLS is what keeps the rows private.
    anon = next(p for p in notice["api_role_privileges"] if p["role"] == "anon")
    assert anon["select"] is True


async def test_create_table_as_is_locked_down_before_it_commits(env: Env) -> None:
    s = env.schema
    result = await execute_transaction_impl(
        env.db,
        env.deps,
        statements=[f"CREATE TABLE {s}.copied AS SELECT * FROM {s}.customers"],
    )
    assert result["statements"][0]["api_exposure"][0]["action"] == "row_level_security_enabled"
    assert await _rls(env, "copied")


async def test_an_existing_table_is_left_alone_by_if_not_exists(env: Env) -> None:
    s = env.schema
    result = await execute_sql_impl(
        env.db, env.deps, sql=f"CREATE TABLE IF NOT EXISTS {s}.customers (id int)"
    )
    assert "api_exposure" not in result
    assert not await _rls(env, "customers")


async def test_views_and_disabling_rls_are_warned_about(env: Env) -> None:
    s = env.schema
    view = await execute_sql_impl(
        env.db, env.deps, sql=f"CREATE VIEW {s}.customer_emails AS SELECT email FROM {s}.customers"
    )
    assert view["api_exposure"][0]["action"] == "warning"
    assert "security_invoker" in view["api_exposure"][0]["why"]

    # A table created now inherits the API grants (customers predates them, so the API
    # roles cannot read it and switching its RLS off warrants no warning).
    await execute_sql_impl(env.db, env.deps, sql=f"CREATE TABLE {s}.public_notes (body text)")
    off = await execute_sql_impl(
        env.db, env.deps, sql=f"ALTER TABLE {s}.public_notes DISABLE ROW LEVEL SECURITY"
    )
    assert off["api_exposure"][0]["action"] == "warning"
    assert "anon" in off["api_exposure"][0]["why"]

    quiet = await execute_sql_impl(
        env.db, env.deps, sql=f"ALTER TABLE {s}.customers DISABLE ROW LEVEL SECURITY"
    )
    assert "api_exposure" not in quiet


async def test_a_schema_the_api_does_not_serve_is_not_touched(
    database_url: str, pg_schema: str
) -> None:
    await _supabase_style(database_url, pg_schema)
    environment = await _make_env(
        database_url, database_url, pg_schema, api_exposed_schemas="somewhere_else"
    )
    try:
        result = await execute_sql_impl(
            environment.db, environment.deps, sql=f"CREATE TABLE {pg_schema}.internal (id int)"
        )
        assert "api_exposure" not in result
        assert not await _rls(environment, "internal")
    finally:
        await environment.db.close(timeout=5)


async def test_exposed_schemas_are_read_from_pgrst_db_schemas(
    database_url: str, pg_schema: str
) -> None:
    """With nothing configured, PostgREST's own setting on the authenticator role wins."""
    await _supabase_style(database_url, pg_schema)
    admin = await asyncpg.connect(database_url)
    try:
        await admin.execute(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticator') "
            "THEN CREATE ROLE authenticator LOGIN NOINHERIT; END IF; END $$"
        )
        await admin.execute(
            f"ALTER ROLE authenticator SET pgrst.db_schemas = 'graphql_public, {pg_schema}'"
        )
        environment = await _make_env(database_url, database_url, pg_schema, api_exposed_schemas="")
        try:
            result = await execute_sql_impl(
                environment.db, environment.deps, sql=f"CREATE TABLE {pg_schema}.served (id int)"
            )
            assert result["api_exposure"][0]["action"] == "row_level_security_enabled"
            assert "pgrst.db_schemas" in result["api_exposure"][0]["why"]
        finally:
            await environment.db.close(timeout=5)
    finally:
        await admin.execute("ALTER ROLE authenticator RESET pgrst.db_schemas")
        await admin.close()


# --- managed backups ---------------------------------------------------------------------


async def _api_role_access(env: Env, qualified: str) -> list[bool]:
    return [
        await env.scalar("SELECT has_table_privilege($1, to_regclass($2), 'SELECT')", role, qualified)
        for role in API_ROLES
    ]


async def test_backup_rows_is_private_and_restorable(env: Env) -> None:
    s, bk = env.schema, env.backup_schema
    taken = await backup_tools.backup_rows_impl(
        env.db,
        env.deps,
        schema=s,
        table="orders",
        filters=[ColumnFilter(column="customer_id", operator="eq", value=1)],
    )
    name = taken["backup"]["name"]
    assert taken["backup"]["rows"] == 2
    assert taken["restore"] == f"restore_backup(name='{name}')"

    # Locked down: no API role can use the schema or read the table, and RLS is on.
    for role in API_ROLES:
        assert await env.scalar("SELECT has_schema_privilege($1, $2, 'USAGE')", role, bk) is False
    assert await _api_role_access(env, f'"{bk}"."{name}"') == [False, False, False]
    assert await env.scalar(
        "SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass($1)", f'"{bk}"."{name}"'
    )

    # Delete what was backed up (order_items first: they reference the orders).
    await execute_transaction_impl(
        env.db,
        env.deps,
        statements=[
            f"DELETE FROM {s}.order_items WHERE order_id IN (1, 2)",
            f"DELETE FROM {s}.orders WHERE customer_id = 1",
        ],
    )
    restored = await backup_tools.restore_backup_impl(env.db, env.deps, name=name)
    assert restored["affected_rows"] == 2
    # The generated column was recomputed, not copied over.
    assert await env.scalar(f'SELECT sum(grand_total) FROM "{s}".orders WHERE customer_id = 1') == 162


async def test_delete_with_backup_takes_the_cascade_with_it(env: Env) -> None:
    """The reported job: rows plus their dependants, with a backup, in one call."""
    s = env.schema
    before = await _counts(env)

    preview = await crud.delete_rows_impl(
        env.db,
        env.deps,
        schema=s,
        table="customers",
        filters=[ColumnFilter(column="id", operator="eq", value=1)],
        backup=True,
        dry_run=True,
    )
    assert preview["dry_run"] is True and preview["affected_rows"] == 1
    assert {t["source"]: t["rows"] for t in preview["backup"]["tables"]} == {
        f"{s}.customers": 1,
        f"{s}.orders": 2,
        f"{s}.order_items": 3,
    }
    assert await _counts(env) == before
    listed = await backup_tools.list_backups_impl(env.db, env.deps)
    assert listed["count"] == 0  # the dry run's backup was rolled back with it

    done = await crud.delete_rows_impl(
        env.db,
        env.deps,
        schema=s,
        table="customers",
        filters=[ColumnFilter(column="id", operator="eq", value=1)],
        backup=True,
    )
    assert done["committed"] is True and done["affected_rows"] == 1
    assert await _counts(env) == (before[0] - 1, before[1] - 2, before[2] - 3)

    listed = await backup_tools.list_backups_impl(env.db, env.deps)
    assert listed["count"] == 1
    assert len(listed["backups"][0]["dependants"]) == 2

    rehearsal = await backup_tools.restore_backup_impl(
        env.db, env.deps, name=done["backup"]["name"], dry_run=True
    )
    assert [r["into"] for r in rehearsal["restored"]] == [
        f"{s}.customers",
        f"{s}.orders",
        f"{s}.order_items",
    ]
    assert await _counts(env) == (before[0] - 1, before[1] - 2, before[2] - 3)

    await backup_tools.restore_backup_impl(env.db, env.deps, name=done["backup"]["name"])
    assert await _counts(env) == before


async def test_batched_delete_finishes_in_one_call_and_can_stop_early(env: Env) -> None:
    s = env.schema
    stopped = await crud.delete_rows_impl(
        env.db,
        env.deps,
        schema=s,
        table="big_numbers",
        filters=[ColumnFilter(column="id", operator="lte", value=1000)],
        batch_size=300,
        max_batches=2,
    )
    assert stopped["affected_rows"] == 600
    assert stopped["complete"] is False
    assert "Call again" in stopped["next"]

    finished = await crud.delete_rows_impl(
        env.db,
        env.deps,
        schema=s,
        table="big_numbers",
        filters=[ColumnFilter(column="id", operator="lte", value=1000)],
        batch_size=300,
        backup=True,
    )
    assert finished["affected_rows"] == 400
    assert finished["complete"] is True
    assert finished["backup"]["rows"] == 400
    assert await env.scalar(f'SELECT count(*) FROM "{s}".big_numbers') == 4000


async def test_restore_names_the_triggers_it_will_fire(env: Env) -> None:
    """Restoring rows into a table with an AFTER INSERT fan-out fires it per row."""
    s = env.schema
    admin = await asyncpg.connect(env.url)
    try:
        await admin.execute(
            f"""
            CREATE TABLE "{s}".notifications (order_id bigint, sent_at timestamptz DEFAULT now());
            CREATE FUNCTION "{s}".fan_out() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN INSERT INTO "{s}".notifications (order_id) VALUES (NEW.id); RETURN NEW; END $$;
            CREATE TRIGGER notify_on_insert AFTER INSERT ON "{s}".orders
                FOR EACH ROW EXECUTE FUNCTION "{s}".fan_out();
            """
        )
    finally:
        await admin.close()

    taken = await backup_tools.backup_rows_impl(
        env.db, env.deps, schema=s, table="orders", all_rows=True
    )
    assert taken["on_restore"][0]["triggers"][0]["name"] == "notify_on_insert"

    await execute_transaction_impl(
        env.db, env.deps, statements=[f"DELETE FROM {s}.order_items", f"DELETE FROM {s}.orders"]
    )
    rehearsal = await backup_tools.restore_backup_impl(
        env.db, env.deps, name=taken["backup"]["name"], dry_run=True
    )
    assert rehearsal["restored"][0]["triggers"][0]["timing"] == "AFTER"
    # The dry run fired the trigger and rolled it back.
    assert await env.scalar(f'SELECT count(*) FROM "{s}".notifications') == 0


async def test_identity_always_columns_keep_their_values_on_restore(env: Env) -> None:
    s = env.schema
    admin = await asyncpg.connect(env.url)
    try:
        await admin.execute(
            f'CREATE TABLE "{s}".events (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, '
            "name text NOT NULL)"
        )
        await admin.execute(f"INSERT INTO \"{s}\".events (name) VALUES ('a'), ('b'), ('c')")
    finally:
        await admin.close()

    done = await crud.delete_rows_impl(
        env.db,
        env.deps,
        schema=s,
        table="events",
        filters=[ColumnFilter(column="name", operator="ne", value="a")],
        backup=True,
    )
    await backup_tools.restore_backup_impl(env.db, env.deps, name=done["backup"]["name"])
    assert await env.scalar(f'SELECT array_agg(id ORDER BY id) FROM "{s}".events') == [1, 2, 3]


async def test_backup_query_covers_rows_filters_cannot_describe(env: Env) -> None:
    s = env.schema
    taken = await backup_tools.backup_query_impl(
        env.db,
        env.deps,
        sql=f"SELECT i.* FROM {s}.order_items i JOIN {s}.orders o ON o.id = i.order_id "
        "WHERE o.status = 'paid'",
        restore_into_schema=s,
        restore_into_table="order_items",
    )
    assert taken["backup"]["rows"] == 2
    assert taken["restore_sql"][0].startswith(f'INSERT INTO "{s}"."order_items"')


async def test_agent_sql_cannot_reach_the_backup_schema(env: Env) -> None:
    await backup_tools.backup_rows_impl(
        env.db, env.deps, schema=env.schema, table="customers", all_rows=True
    )
    for sql in (
        f"SELECT * FROM {env.backup_schema}.backup_registry",
        f"DELETE FROM {env.backup_schema}.backup_registry",
        f"DROP SCHEMA {env.backup_schema} CASCADE",
    ):
        with pytest.raises(PostgresMCPError) as excinfo:
            await execute_sql_impl(env.db, env.deps, sql=sql)
        assert excinfo.value.code == "schema_not_allowed"


async def test_backups_need_a_writable_connection(database_url: str, pg_schema: str) -> None:
    environment = await _make_env(database_url, database_url, pg_schema, read_only=True)
    try:
        with pytest.raises(PostgresMCPError) as excinfo:
            await backup_tools.backup_rows_impl(
                environment.db, environment.deps, schema=pg_schema, table="orders", all_rows=True
            )
        assert excinfo.value.code == "read_only_violation"
    finally:
        await environment.db.close(timeout=5)


# --- through PgBouncer in transaction mode ---------------------------------------------


async def test_safe_writes_work_through_a_transaction_pooler(
    database_url: str, pgbouncer_url: str, pg_schema: str
) -> None:
    await _supabase_style(database_url, pg_schema)
    environment = await _make_env(
        pgbouncer_url, database_url, pg_schema, pgbouncer_transaction_mode=True
    )
    try:
        s = pg_schema
        preview = await execute_transaction_impl(
            environment.db,
            environment.deps,
            statements=[f"DELETE FROM {s}.orders WHERE customer_id = 1"],
            dry_run=True,
        )
        assert preview["statements"][0]["affected_rows"] == 2

        done = await crud.delete_rows_impl(
            environment.db,
            environment.deps,
            schema=s,
            table="customers",
            filters=[ColumnFilter(column="id", operator="eq", value=1)],
            backup=True,
            statement_timeout_ms=5_000,
        )
        assert done["backup"]["rows"] == 6
        await backup_tools.restore_backup_impl(
            environment.db, environment.deps, name=done["backup"]["name"]
        )
        assert await environment.scalar(f'SELECT count(*) FROM "{s}".order_items') == 4
    finally:
        await environment.db.close(timeout=5)
        conn = await asyncpg.connect(database_url)
        try:
            await conn.execute(f'DROP SCHEMA IF EXISTS "{environment.backup_schema}" CASCADE')
        finally:
            await conn.close()
