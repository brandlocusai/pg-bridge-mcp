"""Assertions about the MCP SDK's own API.

This file exists because the SDK already broke us once: ``mcp.server.fastmcp.FastMCP``
was removed in mcp 2.x and became ``mcp.server.mcpserver.MCPServer``. Without these
checks, the next such change would be discovered by a failing deployment rather than by a
failing test.

Each assertion is something the server depends on structurally. If one fails after an SDK
upgrade, the fix is in this codebase, and the failure names the exact thing that moved.
"""

from __future__ import annotations

import inspect

import pytest

pytestmark = pytest.mark.unit


def test_required_sdk_symbols_are_importable() -> None:
    """Everything the server imports from the SDK, in one place."""
    from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.server.transport_security import TransportSecuritySettings
    from mcp.shared.exceptions import MCPError
    from mcp_types import ToolAnnotations

    assert all(
        symbol is not None
        for symbol in (
            MCPServer,
            Context,
            ToolError,
            MCPError,
            ToolAnnotations,
            TransportSecuritySettings,
            ServerRequestContext,
            CallNext,
            HandlerResult,
        )
    )


def test_v1_fastmcp_module_is_gone() -> None:
    """Pins the migration we already made, so a downgrade to mcp 1.x fails loudly here
    rather than at import time in production."""
    with pytest.raises(ModuleNotFoundError):
        import mcp.server.fastmcp  # noqa: F401


def test_streamable_http_app_still_accepts_the_parameters_we_pass() -> None:
    """``host`` and ``transport_security`` are the two that matter most.

    If ``host`` were dropped, the SDK's default of ``127.0.0.1`` would silently re-enable
    localhost-only DNS-rebinding protection and the server would answer every
    reverse-proxied request with HTTP 421.
    """
    from mcp.server.mcpserver import MCPServer

    parameters = inspect.signature(MCPServer.streamable_http_app).parameters
    for name in (
        "streamable_http_path",
        "host",
        "transport_security",
        "stateless_http",
        "json_response",
    ):
        assert name in parameters, f"streamable_http_app lost the {name!r} parameter"


def test_dns_rebinding_default_still_needs_an_explicit_host() -> None:
    """Documents the trap this codebase works around.

    ``host`` defaults to ``127.0.0.1``, and the SDK auto-enables localhost-only Host
    validation when ``transport_security`` is None and the host is a loopback address.
    ``app/mcpsrv/server.py`` therefore always passes both explicitly.
    """
    from mcp.server.mcpserver import MCPServer

    default_host = inspect.signature(MCPServer.streamable_http_app).parameters["host"].default
    assert default_host in ("127.0.0.1", "localhost", "::1"), (
        "the streamable_http_app host default changed; re-check whether "
        "build_app still needs to pass host= to avoid HTTP 421 behind a proxy"
    )


def test_mcpserver_accepts_lifespan_middleware_and_instructions() -> None:
    from mcp.server.mcpserver import MCPServer

    parameters = inspect.signature(MCPServer.__init__).parameters
    for name in ("lifespan", "middleware", "instructions", "version", "name"):
        assert name in parameters, f"MCPServer lost the {name!r} parameter"


def test_custom_route_is_available_for_health_endpoints() -> None:
    from mcp.server.mcpserver import MCPServer

    assert callable(MCPServer.custom_route)
    parameters = inspect.signature(MCPServer.custom_route).parameters
    assert "path" in parameters
    assert "methods" in parameters


def test_tool_annotations_serialize_to_camel_case_on_the_wire() -> None:
    """The fields are snake_case in Python but the MCP spec is camelCase.

    We construct with snake_case (so attribute reads match) and rely on the aliases for
    serialization; this checks the aliases still exist.
    """
    from mcp_types import ToolAnnotations

    dumped = ToolAnnotations(
        read_only_hint=True, destructive_hint=False, open_world_hint=False
    ).model_dump(by_alias=True, exclude_none=True)
    assert dumped == {
        "readOnlyHint": True,
        "destructiveHint": False,
        "openWorldHint": False,
    }


def test_tool_error_message_reaches_the_client() -> None:
    """The whole error-reporting design depends on this.

    ``ToolError`` preserves our message (the SDK wraps it as
    ``Error executing tool <name>: <message>``), whereas ``UnexpectedToolError``
    deliberately discards it. That difference is what lets us return a structured,
    actionable error for anticipated failures while unanticipated ones stay opaque.
    """
    from mcp.server.mcpserver.tools import base

    source = inspect.getsource(base)
    assert 'ToolError(f"Error executing tool {self.name}: {exc}")' in source, (
        "the SDK changed how it renders ToolError; re-check that our JSON error payload "
        "still reaches the client intact"
    )


def test_async_handlers_stay_on_the_event_loop() -> None:
    """In mcp 2.x a *sync* handler is run on a worker thread via
    ``anyio.to_thread.run_sync``. Every tool in this server is ``async def`` so it stays
    on the loop and can await the connection pool."""
    import app.tools.crud as crud_module
    import app.tools.database as database_module
    import app.tools.diagnostics as diagnostics_module
    import app.tools.query as query_module
    import app.tools.schema as schema_module

    for module in (
        schema_module,
        query_module,
        crud_module,
        database_module,
        diagnostics_module,
    ):
        source = inspect.getsource(module.register)
        # Every registered function must be declared async.
        assert "    def " not in source.replace("    async def ", ""), (
            f"{module.__name__}.register contains a synchronous handler; it would be run "
            "on a worker thread and could not await the pool"
        )


def test_client_can_be_constructed_from_a_transport() -> None:
    """The integration and transport tests drive the real app through this."""
    from mcp.client.client import Client
    from mcp.client.streamable_http import streamable_http_client

    assert callable(Client)
    parameters = inspect.signature(streamable_http_client).parameters
    assert "http_client" in parameters, (
        "streamable_http_client lost http_client=, which the in-process ASGI tests need"
    )
