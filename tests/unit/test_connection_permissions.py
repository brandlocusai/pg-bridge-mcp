"""Per-connection permissions for Brandlocus developer tokens.

In platform mode the dashboard is where an administrator decides what a connection may
do, so these pin that the connection's switches, not the server's environment, decide
DDL, EXPLAIN ANALYZE, and what ``database_info`` reports.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Any

import pytest

from app.config.settings import Capability, Settings
from app.context import Principal, ToolDeps, current_principal
from app.exceptions import FeatureDisabledError, ReadOnlyViolationError, SqlPolicyError
from app.mcpsrv import auth as auth_module
from app.mcpsrv.auth import NeonDatabaseTokenVerifier
from app.sql.policy import validate_statement
from app.tools import database as database_tools
from app.tools import query as query_tools
from tests.conftest import make_settings

pytestmark = pytest.mark.unit

CREATE = "CREATE TABLE public.notes (id int)"
CAPS = frozenset({Capability.READ, Capability.WRITE})


def _deps(settings: Settings | None = None) -> ToolDeps:
    return ToolDeps.from_settings(settings or make_settings(read_only=True), CAPS)


def _principal(**overrides: Any) -> Principal:
    values: dict[str, Any] = {
        "kind": "developer_token",
        "token_id": "tok",
        "user_id": "usr",
        "connection_id": "conn",
        "read_only": False,
        "allowed_schemas": ("public",),
    }
    values.update(overrides)
    return Principal(**values)


@contextmanager
def acting_as(principal: Principal) -> Iterator[None]:
    token = current_principal.set(principal)
    try:
        yield
    finally:
        current_principal.reset(token)


# --- DDL --------------------------------------------------------------------------------


def test_connection_ddl_switches_allow_create_table() -> None:
    """The server's env says no DDL; the connection's switches still grant it."""
    deps = _deps()
    with acting_as(_principal(allow_ddl=True, enable_dangerous_tools=True)):
        assert validate_statement(CREATE, deps.policy).writes
        validate_statement("SELECT * FROM public.notes", deps.policy)


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {"allow_ddl": True},
        {"enable_dangerous_tools": True},
        {"read_only": True, "allow_ddl": True, "enable_dangerous_tools": True},
    ],
    ids=["no-switches", "ddl-only", "dangerous-only", "read-only-connection"],
)
def test_ddl_needs_a_writable_connection_and_both_switches(overrides: dict[str, Any]) -> None:
    deps = _deps()
    with acting_as(_principal(**overrides)), pytest.raises(
        (SqlPolicyError, ReadOnlyViolationError)
    ):
        validate_statement(CREATE, deps.policy)


def test_server_wide_ddl_flags_do_not_reach_platform_connections() -> None:
    """Otherwise every writable connection would get DDL at once, invisibly."""
    deps = _deps(make_settings(read_only=False, allow_ddl=True, enable_dangerous_tools=True))
    validate_statement(CREATE, deps.policy)  # a static-secret caller: env governs

    with acting_as(_principal()), pytest.raises(SqlPolicyError, match="dashboard"):
        validate_statement(CREATE, deps.policy)


def test_platform_refusals_name_the_dashboard_not_env_vars() -> None:
    """A developer cannot set ALLOW_DDL, so naming it sends them after the wrong fix."""
    deps = _deps()
    with acting_as(_principal()), pytest.raises(SqlPolicyError) as ddl:
        validate_statement(CREATE, deps.policy)
    with acting_as(_principal(read_only=True)), pytest.raises(ReadOnlyViolationError) as dml:
        validate_statement("INSERT INTO public.notes (id) VALUES (1)", deps.policy)

    for excinfo in (ddl, dml):
        message = str(excinfo.value)
        assert "dashboard" in message
        assert "ALLOW_DDL" not in message
        assert "ENABLE_DANGEROUS_TOOLS" not in message


def test_standalone_refusal_still_names_the_env_vars() -> None:
    deps = _deps(make_settings(read_only=False))
    with pytest.raises(SqlPolicyError, match="ALLOW_DDL and ENABLE_DANGEROUS_TOOLS"):
        validate_statement(CREATE, deps.policy)


# --- EXPLAIN ANALYZE ----------------------------------------------------------------------


class _GateCrossed(Exception):
    """Raised by the fake database: proof the dangerous-tools gate let the call through."""


class _FakeDatabase:
    def read_transaction(self) -> Any:
        raise _GateCrossed


async def test_analyze_is_refused_when_the_connection_disallows_it() -> None:
    deps = _deps(make_settings(enable_dangerous_tools=True))
    with acting_as(_principal()), pytest.raises(FeatureDisabledError, match="dashboard"):
        await query_tools.explain_impl(_FakeDatabase(), deps, sql="SELECT 1", analyze=True)  # type: ignore[arg-type]


async def test_analyze_is_allowed_when_the_connection_enables_dangerous_tools() -> None:
    deps = _deps()
    with acting_as(_principal(enable_dangerous_tools=True)), pytest.raises(_GateCrossed):
        await query_tools.explain_impl(_FakeDatabase(), deps, sql="SELECT 1", analyze=True)  # type: ignore[arg-type]


# --- database_info ------------------------------------------------------------------------


class _NoRowsConnection:
    async def fetchrow(self, *_args: Any) -> None:
        return None


class _StatsOnlyDatabase:
    def __init__(self, *, writable: bool = False) -> None:
        self._writable = writable
        self.facts: dict[str, Any] = {}

    @asynccontextmanager
    async def read_transaction(self) -> AsyncIterator[_NoRowsConnection]:
        yield _NoRowsConnection()

    def stats(self) -> dict[str, Any]:
        counters = {"size": 1, "idle": 1, "in_use": 0, "max_size": 10, "min_size": 0}
        return {"read": counters, **({"write": counters} if self._writable else {})}

    def pool_modes(self) -> dict[str, Any]:
        modes: dict[str, Any] = {"read": {"read_only": True, "guard_verified": True}}
        if self._writable:
            modes["write"] = {"read_only": False}
        return modes


async def _database_info(
    monkeypatch: pytest.MonkeyPatch, deps: ToolDeps, *, writable: bool = False
) -> dict[str, Any]:
    async def no_catalog(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(database_tools, "fetch_one", no_catalog)
    db = _StatsOnlyDatabase(writable=writable)
    return await database_tools.database_info_impl(db, deps)  # type: ignore[arg-type]


async def _server_policy(monkeypatch: pytest.MonkeyPatch, deps: ToolDeps) -> dict[str, Any]:
    return (await _database_info(monkeypatch, deps))["server_policy"]


async def test_database_info_reports_read_only_per_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    """The report: ``transaction_read_only: "on"`` beside ``read_only: false``. The
    session-level value is always the read pool's, so it is reported per pool instead."""
    with acting_as(_principal(read_only=False)):
        info = await _database_info(monkeypatch, _deps(), writable=True)

    assert "transaction_read_only" not in info
    assert info["server_policy"]["read_only"] is False
    assert info["pools"]["read"]["read_only"] is True
    assert info["pools"]["write"]["read_only"] is False
    assert info["pools"]["read"]["size"] == 1  # counters are still there


async def test_database_info_states_the_ddl_the_guard_accepts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.sql.policy import SUPPORTED_ALTER_FORMS

    principal = _principal(
        allow_ddl=True, enable_dangerous_tools=True, connection_slug="supabase-normal"
    )
    with acting_as(principal):
        policy = await _server_policy(monkeypatch, _deps())

    assert policy["connection"] == "supabase-normal"
    assert policy["ddl"]["enabled"] is True
    assert policy["ddl"]["alter"] == list(SUPPORTED_ALTER_FORMS)
    assert "public" in policy["ddl"]["create_drop_schema"]
    assert any("GRANT" in item for item in policy["ddl"]["never_permitted"])


async def test_database_info_reports_the_connections_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The env says read-only; an agent on a Read & Write connection must not be told so."""
    deps = _deps()
    principal = _principal(
        allow_ddl=True, enable_dangerous_tools=True, statement_timeout_ms=7000
    )
    with acting_as(principal):
        policy = await _server_policy(monkeypatch, deps)

    assert policy["policy_source"] == "database_connection"
    assert policy["read_only"] is False
    assert policy["ddl_enabled"] is True
    assert policy["dangerous_tools_enabled"] is True
    assert policy["statement_timeout_ms"] == 7000
    assert policy["allowed_schemas"] == ["public"]


async def test_database_info_reports_the_environment_without_a_principal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    deps = _deps(make_settings(read_only=True, allow_ddl=True, enable_dangerous_tools=True))
    policy = await _server_policy(monkeypatch, deps)

    assert policy["policy_source"] == "server_environment"
    assert policy["read_only"] is True
    # READ_ONLY outranks the DDL flags, so reporting DDL as enabled here would be false.
    assert policy["ddl_enabled"] is False


# --- token verification, end to end -------------------------------------------------------


def _platform_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "token_id": "tok-1",
        "user_id": "usr-1",
        "connection_id": "conn-1",
        "is_revoked": False,
        "expires_at": None,
        "read_only_override": None,
        "allowed_schemas_override": None,
        "connection_slug": "plugagent-postgre",
        "connection_name": "PlugAgent",
        "encrypted_dsn": "ciphertext",
        "conn_read_only": False,
        "conn_allowed_schemas": ["public"],
        "statement_timeout_ms": 15000,
        "max_result_rows": 500,
        "max_result_bytes": 2097152,
        "conn_active": True,
        "conn_allow_ddl": True,
        "conn_enable_dangerous_tools": True,
    }
    row.update(overrides)
    return row


async def _verify(monkeypatch: pytest.MonkeyPatch, row: dict[str, Any]) -> Principal:
    class FakeConnection:
        async def fetchrow(self, _sql: str, *_args: Any) -> dict[str, Any]:
            return row

        async def execute(self, *_args: Any) -> str:
            return "UPDATE 1"

        async def close(self) -> None:
            return None

    async def fake_connect(*_args: Any, **_kwargs: Any) -> FakeConnection:
        return FakeConnection()

    class FakeManager:
        async def get_or_create(self, *_args: Any, **_kwargs: Any) -> object:
            return object()

    monkeypatch.setattr(auth_module.asyncpg, "connect", fake_connect)
    monkeypatch.setattr(
        auth_module, "decrypt_dsn", lambda *_: "postgresql://app:pw@db.invalid:5432/app"
    )
    verifier = NeonDatabaseTokenVerifier(
        "postgresql://platform:pw@platform.invalid:5432/platform",
        "0" * 64,
        FakeManager(),  # type: ignore[arg-type]
    )
    result = await verifier.verify("bl_live_dev_example")
    await asyncio.gather(*verifier._bg_tasks)
    assert result.ok, result.reason
    assert result.principal is not None
    return result.principal


async def test_the_reported_misconfiguration_works_once_ddl_is_granted_per_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reported deployment: flags typed into Allowed Schemas, DDL then granted.

    Before, the allow-list was one schema named "public ENABLE_DANGEROUS_TOOLS
    ALLOW_DDL", so public.* was refused and CREATE TABLE was a dangerous_statement.
    """
    row = _platform_row(conn_allowed_schemas=["public ENABLE_DANGEROUS_TOOLS ALLOW_DDL"])
    principal = await _verify(monkeypatch, row)

    assert principal.allowed_schemas == ("public",)
    assert principal.ddl_enabled

    deps = _deps()
    with acting_as(principal):
        validate_statement(CREATE, deps.policy)
        validate_statement("SELECT * FROM public.notes", deps.policy)


async def test_settings_in_the_schema_field_grant_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Typing ALLOW_DDL into a schema list must never be read as permission."""
    row = _platform_row(
        conn_allowed_schemas=["public ENABLE_DANGEROUS_TOOLS ALLOW_DDL"],
        conn_allow_ddl=False,
        conn_enable_dangerous_tools=False,
    )
    principal = await _verify(monkeypatch, row)

    assert principal.allowed_schemas == ("public",)
    assert not principal.ddl_enabled
    with acting_as(principal), pytest.raises(SqlPolicyError):
        validate_statement(CREATE, _deps().policy)


async def test_a_control_plane_without_the_new_columns_means_no_ddl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """to_jsonb yields NULL for a column that does not exist yet; that must mean off."""
    row = _platform_row(conn_allow_ddl=None, conn_enable_dangerous_tools=None)
    principal = await _verify(monkeypatch, row)
    assert principal.allow_ddl is False
    assert principal.enable_dangerous_tools is False


async def test_an_override_of_only_settings_inherits_the_connection_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty override means inherit; falling to public would widen a reporting-only
    connection to a schema it never allowed."""
    row = _platform_row(
        allowed_schemas_override=["ALLOW_DDL"], conn_allowed_schemas=["reporting"]
    )
    principal = await _verify(monkeypatch, row)
    assert principal.allowed_schemas == ("reporting",)


async def test_a_schema_list_of_only_settings_falls_back_to_public(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _platform_row(conn_allowed_schemas=["ALLOW_DDL"])
    principal = await _verify(monkeypatch, row)
    assert principal.allowed_schemas == ("public",)
