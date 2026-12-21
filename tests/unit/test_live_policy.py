"""What a client is told must follow the caller's live permissions.

From the production report: an administrator switched a connection to read-write (and
then enabled DDL) while an agent was connected. The agent kept the greeting
"PostgreSQL MCP server (read-only)", never received insert_rows / update_rows /
delete_rows, and database_info showed ``transaction_read_only: "on"`` next to
``read_only: false``.

No database is needed: tools/list and policy refusals never touch one.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import httpx2
import pytest
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.subscriptions import InMemorySubscriptionBus, ToolsListChanged
from mcp.server.transport_security import TransportSecuritySettings

from app.config.settings import Capability
from app.context import Principal, ToolDeps, current_principal
from app.lifecycle import AppState
from app.mcpsrv import auth as auth_module
from app.mcpsrv.auth import BearerAuthMiddleware, NeonDatabaseTokenVerifier, VerificationResult
from app.mcpsrv.server import create_mcp_server, server_instructions, summarize_schemas
from app.sql.policy import SUPPORTED_ALTER_FORMS
from tests.conftest import make_settings

pytestmark = pytest.mark.unit

PLATFORM = {
    "platform_database_url": "postgresql://platform:pw@platform.invalid:5432/platform",
    "encryption_master_key": "0" * 64,
}
WRITE_TOOLS = {"insert_rows", "update_rows", "delete_rows"}


def _principal(**overrides: Any) -> Principal:
    values: dict[str, Any] = {
        "kind": "developer_token",
        "token_id": "tok",
        "user_id": "usr",
        "connection_id": "conn",
        "connection_slug": "supabase-normal",
        "read_only": True,
        "allowed_schemas": ("public",),
    }
    values.update(overrides)
    return Principal(**values)


def _instructions_for(principal: Principal | None, **settings: Any) -> str:
    deps = ToolDeps.from_settings(
        make_settings(**settings), frozenset({Capability.READ, Capability.WRITE})
    )
    token = current_principal.set(principal)
    try:
        return server_instructions(deps.settings, deps)
    finally:
        current_principal.reset(token)


# --- instructions ----------------------------------------------------------------------


def test_a_read_write_connection_is_not_greeted_as_read_only() -> None:
    """The server's environment says READ_ONLY=true; the connection says otherwise."""
    text = _instructions_for(_principal(read_only=False), read_only=True)

    first_line = text.splitlines()[0]
    assert "read-write" in first_line
    assert "read-only" not in first_line
    assert "supabase-normal" in first_line
    assert "insert_rows" in text
    assert "Schema changes (CREATE, ALTER, DROP) are not enabled" in text


def test_ddl_instructions_list_exactly_what_the_guard_accepts() -> None:
    text = _instructions_for(
        _principal(read_only=False, allow_ddl=True, enable_dangerous_tools=True)
    )
    assert "schema changes enabled" in text.splitlines()[0]
    for form in SUPPORTED_ALTER_FORMS:
        assert form in text
    assert "CREATE / DROP SCHEMA only for schemas in allowed_schemas (public)" in text
    assert "GRANT, REVOKE" in text  # never permitted, said up front


def test_a_read_only_connection_is_told_so() -> None:
    text = _instructions_for(_principal(read_only=True), read_only=False)
    assert "read-only" in text.splitlines()[0]
    assert "Do not attempt writes" in text


def test_instructions_explain_retryable_and_the_catalog_rule() -> None:
    text = _instructions_for(_principal())
    assert "retryable" in text
    assert "information_schema" in text
    assert "pg_authid" in text
    assert "notifications/tools/list_changed" in text


def test_temporary_schemas_are_counted_not_listed() -> None:
    """The production connection listed 160 pg_temp_N / pg_toast_temp_N schemas."""
    schemas = (
        "public",
        "auth",
        *(f"pg_temp_{i}" for i in range(80)),
        *(f"pg_toast_temp_{i}" for i in range(80)),
    )
    assert summarize_schemas(schemas) == "public, auth (plus 160 temporary schemas)"


# --- the whole loop, over streamable HTTP ----------------------------------------------


class _SwitchableVerifier:
    """Stands in for the platform token check, with a connection an admin can edit."""

    def __init__(self, principal: Principal) -> None:
        self.principal = principal

    async def verify(self, _token: str) -> VerificationResult:
        return VerificationResult(True, principal=self.principal)


@asynccontextmanager
async def _connected(
    verifier: _SwitchableVerifier, received: list[Any], notified: anyio.Event | None = None
) -> AsyncIterator[Client]:
    settings = make_settings(read_only=True, **PLATFORM)
    mcp = create_mcp_server(settings, AppState(), db_factory=object)
    app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        host="0.0.0.0",  # not bound; see app/mcpsrv/server.py on HTTP 421
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    app.add_middleware(BearerAuthMiddleware, verifier=verifier, protected_path="/mcp")

    async def on_message(message: Any) -> None:
        received.append(message)
        if notified is not None and _tools_changed([message]):
            notified.set()

    async with app.router.lifespan_context(app), httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        base_url="https://mcp.example.com",
        headers={"Authorization": "Bearer bl_live_dev_example"},
    ) as http:
        transport = streamable_http_client("https://mcp.example.com/mcp", http_client=http)
        # A handshake-era client: the protocol Claude Code and most clients speak today.
        async with Client(transport, mode="legacy", message_handler=on_message) as client:
            yield client


def _tools_changed(received: list[Any]) -> bool:
    return any("tools/list_changed" in repr(m) or "ToolListChanged" in repr(m) for m in received)


async def test_enabling_writes_mid_session_reaches_the_connected_client() -> None:
    verifier = _SwitchableVerifier(_principal(read_only=True))
    received: list[Any] = []
    notified = anyio.Event()

    async with _connected(verifier, received, notified) as client:
        assert client.instructions is not None
        assert "read-only" in client.instructions.splitlines()[0]
        assert client.server_capabilities.tools is not None
        assert client.server_capabilities.tools.list_changed is True

        before = {tool.name for tool in (await client.list_tools()).tools}
        assert not before & WRITE_TOOLS

        # The administrator switches the connection to Read & Write.
        verifier.principal = dataclasses.replace(verifier.principal, read_only=False)

        # The agent's next call of any kind carries the notice ahead of its answer.
        result = await client.call_tool("execute_sql", {"sql": "TRUNCATE public.t"})
        body = json.loads(result.content[0].text[result.content[0].text.index("{") :])
        assert body["error"] == "dangerous_statement"
        with anyio.fail_after(5):
            await notified.wait()

        after = {tool.name for tool in (await client.list_tools()).tools}
        assert after >= WRITE_TOOLS


async def test_no_notice_while_the_policy_is_unchanged() -> None:
    verifier = _SwitchableVerifier(_principal(read_only=True))
    received: list[Any] = []

    async with _connected(verifier, received) as client:
        await client.list_tools()
        for _ in range(3):
            await client.call_tool("execute_sql", {"sql": "TRUNCATE public.t"})
        assert not _tools_changed(received)


# --- 2026-07-28 clients: the subscriptions/listen stream -------------------------------


async def test_a_listening_client_hears_events_published_on_the_shared_bus() -> None:
    """The verifier publishes on the bus it shares with the server (see build_app)."""
    bus = InMemorySubscriptionBus()
    mcp = create_mcp_server(make_settings(**PLATFORM), AppState(), db_factory=object,
                            subscriptions=bus)

    async with Client(mcp) as client, client.listen(tools_list_changed=True) as sub:
        await bus.publish(ToolsListChanged())
        with anyio.fail_after(5):
            event = await sub.__anext__()
        assert "Tools" in type(event).__name__


async def test_the_verifier_reports_an_admin_change_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row: dict[str, Any] = {
        "token_id": "11111111-1111-1111-1111-111111111111",
        "user_id": "22222222-2222-2222-2222-222222222222",
        "connection_id": "33333333-3333-3333-3333-333333333333",
        "is_revoked": False,
        "expires_at": None,
        "read_only_override": None,
        "allowed_schemas_override": None,
        "connection_slug": "supabase-normal",
        "connection_name": "Supabase",
        "encrypted_dsn": "ciphertext",
        "conn_read_only": True,
        "conn_allowed_schemas": ["public"],
        "statement_timeout_ms": 15000,
        "max_result_rows": 500,
        "max_result_bytes": 2097152,
        "conn_active": True,
        "conn_allow_ddl": False,
        "conn_enable_dangerous_tools": False,
    }

    class FakeConnection:
        async def fetchrow(self, *_args: Any) -> dict[str, Any]:
            return dict(row)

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
    monkeypatch.setattr(auth_module, "decrypt_dsn", lambda *_: "postgresql://a:b@db.invalid/x")

    changes: list[Principal] = []

    async def on_change(principal: Principal) -> None:
        changes.append(principal)

    verifier = NeonDatabaseTokenVerifier(
        PLATFORM["platform_database_url"],
        PLATFORM["encryption_master_key"],
        FakeManager(),  # type: ignore[arg-type]
        cache_ttl_seconds=0,  # every call refreshes, as after the 2 s TTL
        on_policy_change=on_change,
    )

    await verifier.verify("bl_live_dev_example")
    await verifier.verify("bl_live_dev_example")
    assert changes == []  # first sight and an unchanged refresh are not changes

    row["conn_read_only"] = False  # the administrator enables writes
    await verifier.verify("bl_live_dev_example")
    await verifier.verify("bl_live_dev_example")

    assert len(changes) == 1
    assert changes[0].read_only is False


# --- reviewed migrations: listed only where switched on ---------------------------------

MIGRATION_TOOLS = {"propose_migration", "apply_migration", "list_migrations"}


async def test_migration_tools_are_listed_only_for_connections_that_allow_them() -> None:
    from app.platform.migrations import MigrationStore

    mcp = create_mcp_server(
        make_settings(**PLATFORM),
        AppState(),
        db_factory=object,
        migration_store=MigrationStore(PLATFORM["platform_database_url"]),
    )

    async def visible(principal: Principal) -> set[str]:
        token = current_principal.set(principal)
        try:
            return {tool.name for tool in await mcp.list_tools()} & MIGRATION_TOOLS
        finally:
            current_principal.reset(token)

    assert await visible(_principal(read_only=False)) == set()
    assert await visible(_principal(read_only=False, allow_migrations=True)) == MIGRATION_TOOLS
    # The switch alone is not enough: a read-only connection never applies anything.
    assert await visible(_principal(read_only=True, allow_migrations=True)) == set()

    token = current_principal.set(_principal(read_only=False))
    try:
        refused = await mcp.call_tool("apply_migration", {"migration_id": "x"})
    finally:
        current_principal.reset(token)
    assert json.loads(refused.content[0].text)["error"] == "feature_disabled"


def test_switching_migrations_on_counts_as_a_policy_change() -> None:
    """So a connected client is sent tools/list_changed and sees the new tools."""
    before = _principal(read_only=False)
    after = dataclasses.replace(before, allow_migrations=True)
    assert before.policy_fingerprint() != after.policy_fingerprint()


def test_skipping_admin_approval_needs_migrations_on_and_is_told_to_the_agent() -> None:
    """The switch does nothing alone, and changes the instructions where it applies."""
    reviewed = _principal(read_only=False, allow_migrations=True)
    auto = dataclasses.replace(reviewed, auto_approve_migrations=True)
    assert auto.migrations_auto_approved
    assert reviewed.policy_fingerprint() != auto.policy_fingerprint()
    assert not dataclasses.replace(auto, allow_migrations=False).migrations_auto_approved
    assert not dataclasses.replace(auto, read_only=True).migrations_auto_approved

    assert "skips admin review" not in _instructions_for(reviewed, read_only=False)
    assert "skips admin review" in _instructions_for(auto, read_only=False)


def test_standalone_servers_have_no_migration_tools() -> None:
    """Nothing to review in without the control plane."""
    import asyncio

    mcp = create_mcp_server(make_settings(read_only=False), AppState(), db_factory=object)
    names = {tool.name for tool in asyncio.run(mcp.list_tools())}
    assert not names & MIGRATION_TOOLS
