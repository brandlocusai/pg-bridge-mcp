"""HTTP transport behaviour of the real assembled application.

These drive ``build_app()`` in-process over ``httpx2.ASGITransport`` — no uvicorn, no
socket — so they test the actual middleware stack, route table and transport-security
configuration rather than a stand-in.

The most important test here is the ``Host`` header one. The SDK auto-enables
localhost-only DNS-rebinding protection when ``transport_security`` is ``None`` and
``host`` is a loopback address (and ``127.0.0.1`` is the parameter's default), which
answers every reverse-proxied request with **HTTP 421**. That failure is invisible in
local testing and total in production, so it gets a regression test.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx2
import pytest

from app.config.settings import Settings
from app.lifecycle import AppState
from app.mcpsrv.server import build_app, build_transport_security
from tests.conftest import TEST_SECRET, make_settings

pytestmark = pytest.mark.security

# Requests that reach the MCP endpoint must look like MCP requests, or the transport
# rejects them on content-type grounds before auth is even considered.
MCP_HEADERS = {
    "content-type": "application/json",
    "accept": "application/json, text/event-stream",
}
LIST_TOOLS = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


def client_for(settings: Settings) -> tuple[object, AppState]:
    state = AppState()
    app = build_app(settings, state=state, db_factory=object)
    return app, state


@asynccontextmanager
async def running(app: object) -> AsyncIterator[None]:
    """Enter the application's lifespan.

    A request that is *rejected* (401, 421) never reaches the MCP layer, so it works on a
    cold app. A request that gets through needs the streamable-HTTP session manager,
    which the Starlette lifespan starts — so any test asserting on a successful request
    must run inside this.

    ``db_factory=object`` keeps it database-free: the sentinel stands in for the pool and
    is never queried, since these tests assert on transport behaviour only.
    """
    async with app.router.lifespan_context(app):  # type: ignore[attr-defined]
        yield


async def request(
    app: object,
    method: str,
    path: str,
    *,
    host: str = "mcp.example.com",
    headers: dict[str, str] | None = None,
    json: object | None = None,
) -> httpx2.Response:
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),  # type: ignore[arg-type]
        base_url=f"https://{host}",
    ) as client:
        return await client.request(method, path, headers=headers, json=json)


# --- the HTTP 421 regression ------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "mcp.example.com",
        "postgres-mcp.fly.dev",
        "10.0.1.42:8000",
        "some-dockploy-domain.example.org",
    ],
)
async def test_foreign_host_headers_are_not_rejected(host: str) -> None:
    """The specific Dockploy failure mode.

    Behind a reverse proxy the ``Host`` header is the public domain, never localhost. If
    DNS-rebinding protection were left at the SDK's default this would be a 421 and the
    deployment would be entirely broken while working perfectly on a developer's machine.
    """
    app, _ = client_for(make_settings())
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),  # type: ignore[arg-type]
        base_url=f"https://{host}",
    ) as client:
        response = await client.get("/health")
    assert response.status_code == 200, f"Host: {host} was rejected"
    assert response.status_code != 421


async def test_mcp_endpoint_accepts_a_foreign_host_header() -> None:
    """Same property on the endpoint that matters, not just on health."""
    app, _ = client_for(make_settings())
    async with running(app):
        response = await request(
            app,
            "POST",
            "/mcp",
            host="mcp.example.com",
            headers={**MCP_HEADERS, "Authorization": f"Bearer {TEST_SECRET}"},
            json=LIST_TOOLS,
        )
    assert response.status_code != 421


def test_transport_security_is_disabled_unless_hosts_are_configured() -> None:
    """Empty allow-lists must mean "off", not "allow nothing".

    Enabling protection with an empty list would reject every request, so the default has
    to be explicit about being disabled — the reverse proxy is the network boundary in
    this deployment model.
    """
    security = build_transport_security(make_settings())
    assert security.enable_dns_rebinding_protection is False


def test_configuring_allowed_hosts_turns_protection_on() -> None:
    security = build_transport_security(
        make_settings(mcp_allowed_hosts="mcp.example.com,mcp.example.com:*")
    )
    assert security.enable_dns_rebinding_protection is True
    assert "mcp.example.com" in security.allowed_hosts


async def test_configured_host_allow_list_rejects_other_hosts() -> None:
    """When an operator does lock the server down, it must actually be locked down."""
    app, _ = client_for(make_settings(mcp_allowed_hosts="mcp.example.com"))
    async with running(app):
        allowed = await request(
            app,
            "POST",
            "/mcp",
            host="mcp.example.com",
            headers={**MCP_HEADERS, "Authorization": f"Bearer {TEST_SECRET}"},
            json=LIST_TOOLS,
        )
        denied = await request(
            app,
            "POST",
            "/mcp",
            host="evil.example.net",
            headers={**MCP_HEADERS, "Authorization": f"Bearer {TEST_SECRET}"},
            json=LIST_TOOLS,
        )
    assert allowed.status_code != 421
    assert denied.status_code == 421


# --- auth on the assembled app ----------------------------------------------------------


async def test_mcp_requires_authentication() -> None:
    app, _ = client_for(make_settings())
    response = await request(app, "POST", "/mcp", headers=MCP_HEADERS, json=LIST_TOOLS)
    assert response.status_code == 401
    assert response.json()["error"] == "unauthorized"


async def test_wrong_secret_is_rejected_on_the_assembled_app() -> None:
    app, _ = client_for(make_settings())
    response = await request(
        app,
        "POST",
        "/mcp",
        headers={**MCP_HEADERS, "Authorization": "Bearer not-the-configured-secret-000000"},
        json=LIST_TOOLS,
    )
    assert response.status_code == 401


# A bare `tools/list` has no preceding `initialize`, so the MCP protocol layer answers
# 400 ("Bad Request: missing session"). That is the *expected* response here and it is
# the proof the request got through: anything rejected by auth would have been a 401
# before the protocol was ever consulted. The full initialize -> tools/list -> tools/call
# handshake is exercised in tests/integration/test_mcp_end_to_end.py with a real client.


async def test_correct_secret_reaches_the_mcp_layer() -> None:
    app, _ = client_for(make_settings())
    async with running(app):
        response = await request(
            app,
            "POST",
            "/mcp",
            headers={**MCP_HEADERS, "Authorization": f"Bearer {TEST_SECRET}"},
            json=LIST_TOOLS,
        )
    assert response.status_code != 401
    assert response.status_code != 421


async def test_disabling_auth_opens_the_endpoint() -> None:
    app, _ = client_for(make_settings(mcp_auth_enabled=False, mcp_secret=""))
    async with running(app):
        response = await request(app, "POST", "/mcp", headers=MCP_HEADERS, json=LIST_TOOLS)
    assert response.status_code != 401


async def test_a_custom_mcp_path_is_the_one_protected() -> None:
    app, _ = client_for(make_settings(mcp_path="/db"))
    unauthenticated = await request(app, "POST", "/db", headers=MCP_HEADERS, json=LIST_TOOLS)
    assert unauthenticated.status_code == 401
    # And the default path no longer exists at all.
    missing = await request(app, "POST", "/mcp", headers=MCP_HEADERS, json=LIST_TOOLS)
    assert missing.status_code == 404


# --- health endpoints -------------------------------------------------------------------


async def test_liveness_is_public_and_does_not_touch_the_database() -> None:
    """``db_factory=object`` means the "pool" cannot answer a query.

    Liveness returning 200 anyway is the property under test: if it probed the database,
    an outage would make Docker restart-loop every container, converting a database blip
    into an availability incident plus a connection storm on recovery.
    """
    app, _ = client_for(make_settings())
    response = await request(app, "GET", "/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "healthy"
    assert body["name"] == "postgres-mcp"
    assert "version" in body


async def test_readiness_reports_not_ready_before_startup() -> None:
    """State is per-application, so a test can observe the pre-startup condition."""
    state = AppState()
    app = build_app(make_settings(), state=state, db_factory=object)
    assert state.ready is False
    response = await request(app, "GET", "/health/ready")
    assert response.status_code == 503
    assert response.json()["reason"] == "starting"


async def test_readiness_reports_draining_during_shutdown() -> None:
    """Readiness must go red *before* the pool closes, so a proxy stops routing here
    while in-flight requests finish. That ordering is what makes a rolling deploy
    produce no errors."""
    state = AppState()
    app = build_app(make_settings(), state=state, db_factory=object)
    state.mark_draining()

    response = await request(app, "GET", "/health/ready")
    assert response.status_code == 503
    assert response.json()["reason"] == "draining"


async def test_health_endpoints_need_no_credentials() -> None:
    app, _ = client_for(make_settings())
    for path in ("/health", "/health/ready"):
        response = await request(app, "GET", path)
        assert response.status_code in (200, 503), path
        assert response.status_code != 401, path
