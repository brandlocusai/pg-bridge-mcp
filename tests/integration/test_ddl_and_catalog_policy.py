"""DDL and catalog rules against a real database.

The policy corpus in tests/security proves what the guard accepts; this proves that what
it accepts actually runs and does what it says, and that what it refuses never reaches
PostgreSQL. The statements are the production session's, rebuilt on the fixture schema.
"""

from __future__ import annotations

import asyncpg
import pytest

from app.db.execute import Limits, execute_sql_statement
from app.db.pool import Database
from app.exceptions import PostgresMCPError
from app.sql.policy import SqlPolicy

pytestmark = pytest.mark.integration

LIMITS = Limits(max_rows=100, max_bytes=1_048_576, max_cell_chars=4_096)


def _ddl_policy(schema: str) -> SqlPolicy:
    return SqlPolicy(
        read_only=False,
        allow_dml=True,
        allow_ddl=True,
        allowed_schemas=(schema,),
        platform_managed=True,
    )


async def _scalar(database_url: str, sql: str) -> object:
    conn = await asyncpg.connect(database_url)
    try:
        return await conn.fetchval(sql)
    finally:
        await conn.close()


async def test_row_level_security_can_be_enabled_and_disabled(
    database_url: str, pg_schema: str, writable_db: Database
) -> None:
    """Refused in the session as "ALTER is not a statement this server supports"."""
    policy = _ddl_policy(pg_schema)
    rls = f"SELECT relrowsecurity FROM pg_class WHERE oid = '{pg_schema}.customers'::regclass"

    await execute_sql_statement(
        writable_db,
        f"alter table {pg_schema}.customers enable row level security",
        policy=policy,
        limits=LIMITS,
    )
    assert await _scalar(database_url, rls) is True

    await execute_sql_statement(
        writable_db,
        f"ALTER TABLE {pg_schema}.customers DISABLE ROW LEVEL SECURITY",
        policy=policy,
        limits=LIMITS,
    )
    assert await _scalar(database_url, rls) is False


async def test_a_trigger_can_be_disabled_and_re_enabled(
    database_url: str, pg_schema: str, writable_db: Database
) -> None:
    policy = _ddl_policy(pg_schema)
    state = (
        "SELECT tgenabled::text FROM pg_trigger "
        f"WHERE tgrelid = '{pg_schema}.orders'::regclass AND tgname = 'orders_set_shipped_at'"
    )

    await execute_sql_statement(
        writable_db,
        f"ALTER TABLE {pg_schema}.orders DISABLE TRIGGER orders_set_shipped_at",
        policy=policy,
        limits=LIMITS,
    )
    assert await _scalar(database_url, state) == "D"

    await execute_sql_statement(
        writable_db,
        f"ALTER TABLE {pg_schema}.orders ENABLE TRIGGER USER",
        policy=policy,
        limits=LIMITS,
    )
    assert await _scalar(database_url, state) == "O"


async def test_a_schema_outside_the_allow_list_is_never_created(
    database_url: str, pg_schema: str, writable_db: Database
) -> None:
    """The session created `backup` and was then refused every table in it."""
    outside = f"{pg_schema}_backup"
    with pytest.raises(PostgresMCPError) as excinfo:
        await execute_sql_statement(
            writable_db,
            f"CREATE SCHEMA IF NOT EXISTS {outside}",
            policy=_ddl_policy(pg_schema),
            limits=LIMITS,
        )
    assert excinfo.value.code == "schema_not_allowed"
    exists = f"SELECT count(*) FROM pg_namespace WHERE nspname = '{outside}'"
    assert await _scalar(database_url, exists) == 0


async def test_dropping_a_schema_outside_the_allow_list_is_refused(
    database_url: str, pg_schema: str, writable_db: Database
) -> None:
    """``DROP SCHEMA auth CASCADE`` used to pass an allow-list that did not include auth."""
    victim = f"{pg_schema}_other"
    setup = await asyncpg.connect(database_url)
    try:
        await setup.execute(f"CREATE SCHEMA {victim}")
        try:
            with pytest.raises(PostgresMCPError) as excinfo:
                await execute_sql_statement(
                    writable_db,
                    f"DROP SCHEMA {victim} CASCADE",
                    policy=_ddl_policy(pg_schema),
                    limits=LIMITS,
                )
            assert excinfo.value.code == "schema_not_allowed"
            assert await setup.fetchval(
                f"SELECT count(*) FROM pg_namespace WHERE nspname = '{victim}'"
            ) == 1
        finally:
            await setup.execute(f"DROP SCHEMA IF EXISTS {victim} CASCADE")
    finally:
        await setup.close()


async def test_information_schema_is_readable_and_filtered_by_privilege(
    pg_schema: str, read_only_db: Database
) -> None:
    """Refused in the session as schema_not_allowed, twice."""
    result = await execute_sql_statement(
        read_only_db,
        "SELECT column_name FROM information_schema.columns "
        f"WHERE table_schema = '{pg_schema}' AND table_name = 'orders' ORDER BY ordinal_position",
        policy=SqlPolicy(read_only=True, allowed_schemas=(pg_schema,)),
        limits=LIMITS,
    )
    assert [row[0] for row in result.rows][:3] == ["id", "customer_id", "status"]


async def test_credential_catalogs_stay_refused_for_a_superuser_role(
    read_only_db: Database,
) -> None:
    """The test role is a superuser, so PostgreSQL itself would hand these over."""
    for sql in ("SELECT rolpassword FROM pg_authid", "SELECT * FROM pg_catalog.pg_shadow"):
        with pytest.raises(PostgresMCPError) as excinfo:
            await execute_sql_statement(
                read_only_db, sql, policy=SqlPolicy(read_only=True), limits=LIMITS
            )
        assert excinfo.value.code == "schema_not_allowed"


async def test_database_info_pools_report_their_own_read_only_mode(
    writable_db: Database,
) -> None:
    modes = writable_db.pool_modes()
    assert modes["read"]["read_only"] is True
    assert modes["read"]["guard_verified"] is True
    assert modes["write"]["read_only"] is False
