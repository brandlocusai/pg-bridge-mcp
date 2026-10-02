"""Composition root: builds the MCPServer and the ASGI app (L6).

The only module that constructs an :class:`MCPServer`, and the only one that knows which
tool modules exist. Tool modules never import this file, so there is no cycle.

Two things here are easy to get wrong and expensive to debug:

**``host=`` must be passed to ``streamable_http_app()``.** Inside the SDK, when
``transport_security`` is ``None`` *and* ``host`` is one of ``127.0.0.1``/``localhost``/
``::1`` — and ``127.0.0.1`` is the parameter's default — it silently enables DNS-rebinding
protection that only accepts localhost ``Host`` headers, rejecting everything else with
**HTTP 421**. Behind Dockploy's reverse proxy the ``Host`` header is the public domain, so
calling ``streamable_http_app()`` with no arguments produces a server that 421s every real
request while working perfectly in local testing.

**The returned Starlette app is used directly, never mounted.** It already carries
``lifespan=lambda app: session_manager.run()``. Wrapping it in ``Mount`` would silence
that lifespan (mounted sub-apps do not receive lifespan events), so we would have to enter
``mcp.session_manager.run()`` by hand — reaching into a private attribute, duplicating its
run-once guard, and getting the anyio cancel-scope nesting right. No benefit, real risk.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.api.health import make_liveness, make_readiness
from app.config.logging import get_logger
from app.config.settings import Capability, Settings, enabled_capabilities
from app.context import AppContext, ToolDeps, current_principal
from app.db.manager import MultiTenantDatabaseManager
from app.db.pool import Database
from app.lifecycle import AppState
from app.mcpsrv.auth import BearerAuthMiddleware, NeonDatabaseTokenVerifier, StaticSecretVerifier
from app.mcpsrv.errors import ErrorTranslator
from app.mcpsrv.middleware import build_concurrency_limiter, build_request_logger
from app.observability.audit import PlatformAuditLogger
from app.observability.redact import Redactor
from app.tools import crud, database, diagnostics, query, schema
from app.version import VERSION

log = get_logger(__name__)

Registrar = Callable[[MCPServer, ToolDeps, ErrorTranslator], None]

# Which tool groups exist and what capability each requires. A declarative table rather
# than `if settings.read_only` checks inside the tool modules: a module that self-checks
# in three places eventually grows a fourth that forgets, whereas this can be
# snapshot-tested per flag combination in one place.
REGISTRARS: tuple[tuple[Capability, Registrar], ...] = (
    (Capability.READ, schema.register),
    (Capability.READ, query.register),
    (Capability.READ, database.register),
    (Capability.READ, diagnostics.register),
    (Capability.WRITE, crud.register),
)


def server_instructions(settings: Settings) -> str:
    """Guidance handed to the client once, at initialize.

    Put here rather than repeated across 27 tool descriptions: this text is sent a single
    time per session, while tool descriptions are re-sent with every request. It is also
    where the *server's* constraints belong, since they are properties of the deployment
    rather than of any one tool.
    """
    mode = "read-only" if settings.read_only else "read-write"
    lines = [
        f"PostgreSQL MCP server ({mode}).",
        "",
        "Recommended workflow for an unfamiliar database:",
        "  1. list_schemas       - find the schemas",
        "  2. list_tables        - find the tables, with row estimates and sizes",
        "  3. describe_table     - one call gives columns, keys, indexes, constraints",
        "  4. list_enum_types    - check valid enum labels before filtering on one",
        "  5. execute_sql        - run the query",
        "",
        "Choosing a data tool:",
        "  read_table   - rows from one table, with paging. No SQL needed.",
        "  query_table  - the same plus structured filters. No SQL needed.",
        "  execute_sql  - joins, aggregates, window functions, anything else.",
        "",
        "Server-side limits, enforced regardless of what is requested:",
        f"  - results are capped at {settings.max_result_rows} rows and "
        f"{settings.max_result_bytes} bytes; check the 'truncated' field before drawing "
        "conclusions from a result set",
        f"  - queries are cancelled after {settings.statement_timeout_ms} ms",
        f"  - SQL longer than {settings.max_query_length} characters is refused",
        "  - one statement per call; chained statements are refused",
    ]

    is_multi_tenant = bool(settings.platform_database_url.get_secret_value().strip())
    if is_multi_tenant:
        lines += [
            "",
            "Brandlocus Multi-Tenant Platform Mode: Access permissions (read-only vs. read-write) "
            "are dynamically governed by your administrator's database connection configuration. "
            "If your assigned database connection has write access enabled, INSERT, UPDATE, and DELETE "
            "are accepted via execute_sql, insert_rows, update_rows, and delete_rows. "
            "CREATE, ALTER and DROP are accepted only if the connection also allows schema "
            "changes (DDL). If your connection is configured as read-only, write operations "
            "are safely blocked. Call database_info to see your connection's effective "
            "permissions (read_only, ddl_enabled, allowed_schemas) before attempting writes.",
        ]
    elif settings.read_only:
        lines += [
            "",
            "This server is read-only. INSERT, UPDATE, DELETE and DDL are refused by the "
            "SQL policy layer and also by PostgreSQL itself, which runs every query in a "
            "read-only transaction. Do not attempt writes.",
        ]
    else:
        lines += [
            "",
            "Writes are enabled. Prefer insert_rows / update_rows / delete_rows over raw "
            "SQL: they validate identifiers, bind values as parameters, and refuse an "
            "unscoped UPDATE or DELETE unless all_rows=true is passed on purpose.",
        ]

    # In platform mode ALLOWED_SCHEMAS covers only static-secret callers; a developer's
    # schemas come from their connection, so naming the server's list would mislead.
    if settings.allowed_schema_list and not is_multi_tenant:
        lines += [
            "",
            f"Only these schemas are accessible: {', '.join(settings.allowed_schema_list)}.",
        ]

    lines += [
        "",
        "Errors are returned as JSON with a stable 'error' code (for example "
        "query_timeout, read_only_violation, undefined_table, dangerous_statement). "
        "Branch on the code, not the message text.",
    ]
    return "\n".join(lines)


WRITE_TOOLS: frozenset[str] = frozenset({"insert_rows", "update_rows", "delete_rows"})


class DynamicMCPServer(MCPServer[Any]):
    """MCPServer that dynamically adjusts tools/list based on caller's effective read_only policy."""

    def __init__(self, *args: Any, default_read_only: bool = True, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._default_read_only = default_read_only

    async def list_tools(self) -> list[Any]:
        tools = await super().list_tools()
        principal = current_principal.get()
        is_read_only = principal.read_only if principal is not None else self._default_read_only
        if is_read_only:
            return [t for t in tools if t.name not in WRITE_TOOLS]
        return tools

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Any = None,
    ) -> Any:
        principal = current_principal.get()
        is_read_only = principal.read_only if principal is not None else self._default_read_only
        if is_read_only and name in WRITE_TOOLS:
            from mcp.types import CallToolResult, TextContent

            return CallToolResult(
                content=[
                    TextContent(
                        type="text",
                        text=f"Tool '{name}' is not available: current database connection is read-only.",
                    )
                ],
                is_error=True,
            )
        return await super().call_tool(name, arguments, context)


def create_mcp_server(
    settings: Settings,
    state: AppState,
    *,
    db_factory: Callable[[], object] | None = None,
    db_manager: MultiTenantDatabaseManager | None = None,
    audit_logger: PlatformAuditLogger | None = None,
) -> MCPServer:
    """Build the MCP server: lifespan, middleware, and the enabled tools.

    Args:
        settings: Validated configuration.
        state: Per-application state, updated by the lifespan so the health endpoints
            can see the pool.
        db_factory: Test seam. When given, called instead of ``Database.create`` so a
            fake database can be injected without a live PostgreSQL.
        db_manager: Optional multi-tenant pool manager for Brandlocus multi-connection routing.
        audit_logger: Optional audit logger for persisting telemetry to Neon.
    """
    capabilities = enabled_capabilities(settings)
    if db_manager is not None or settings.platform_database_url.get_secret_value().strip():
        # In Brandlocus multi-tenant platform mode, connections dynamically declare read-only vs read-write.
        # Register both READ and WRITE capabilities so write tools are available to clients;
        # individual caller permissions are checked per request by deps.policy and Database.
        capabilities = capabilities | frozenset({Capability.WRITE})

    deps = ToolDeps.from_settings(settings, capabilities)
    redactor = Redactor(settings.redaction_targets())
    translator = ErrorTranslator(redactor)

    @asynccontextmanager
    async def lifespan(_server: MCPServer) -> AsyncGenerator[AppContext]:
        """Own the connection pool for the process lifetime.

        Entered once when the session manager starts, not per request or per session, so
        the pool is created once and shared by every tool call.
        """
        if db_factory is not None:
            db = db_factory()
        else:
            db = await Database.create(settings)

        if audit_logger is not None:
            await audit_logger.start()

        state.mark_ready(db)  # type: ignore[arg-type]
        log.info(
            "server_ready",
            version=VERSION,
            read_only=settings.read_only,
            capabilities=sorted(str(c) for c in capabilities),
            auth_enabled=settings.mcp_auth_enabled,
        )
        try:
            yield AppContext(db=db, settings=settings, deps=deps, db_manager=db_manager)  # type: ignore[arg-type]
        finally:
            # Readiness must go red before the pool closes, so a proxy stops routing
            # here while in-flight requests finish.
            state.mark_draining()
            log.info("server_draining")
            close = getattr(db, "close", None)
            if close is not None:
                await close(timeout=settings.shutdown_grace_seconds)
            if db_manager is not None:
                await db_manager.close_all(shutdown_timeout=settings.shutdown_grace_seconds)
            if audit_logger is not None:
                await audit_logger.close(timeout=settings.shutdown_grace_seconds)
            log.info("server_stopped")

    mcp = DynamicMCPServer(
        name="postgres-mcp",
        title="PostgreSQL MCP Server",
        version=VERSION,
        instructions=server_instructions(settings),
        lifespan=lifespan,
        default_read_only=settings.read_only,
        # Outermost first. Logging wraps the limiter so a rejected request is still
        # recorded with its timing and outcome.
        middleware=[
            build_request_logger(log_sql=settings.log_sql, audit_logger=audit_logger),
            build_concurrency_limiter(settings.max_concurrent_requests),
        ],
    )

    for capability, register in REGISTRARS:
        if capability in capabilities:
            register(mcp, deps, translator)

    _register_health_routes(mcp, state, settings)
    return mcp


def _register_health_routes(mcp: MCPServer, state: AppState, settings: Settings) -> None:
    """Attach the health endpoints.

    ``custom_route`` handlers are never authenticated by the SDK, which is exactly right
    here: a container orchestrator cannot present a bearer token. It also means the
    response bodies are public documents — see ``app/api/health.py``.
    """
    liveness = make_liveness(state, settings)
    readiness = make_readiness(state, settings)

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request: Request) -> JSONResponse:
        return await liveness(request)

    @mcp.custom_route("/health/ready", methods=["GET"])
    async def health_ready(request: Request) -> JSONResponse:
        return await readiness(request)


def build_transport_security(settings: Settings) -> TransportSecuritySettings:
    """Configure Host/Origin validation.

    Empty allow-lists mean protection is *disabled*, which is the correct default for
    this deployment model: the server sits behind Dockploy's reverse proxy, which sets
    ``Host`` to the public domain and is itself the network boundary. Enabling protection
    without knowing that domain would reject every request with a 421.

    Setting ``MCP_ALLOWED_HOSTS`` turns it on, which is worth doing when the container
    port is reachable directly, and is required for browser-based clients.
    """
    hosts = settings.allowed_host_list
    origins = settings.allowed_origin_list

    if not hosts and not origins:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(hosts),
        allowed_origins=list(origins),
    )


def build_app(
    settings: Settings,
    *,
    state: AppState | None = None,
    db_factory: Callable[[], object] | None = None,
) -> Starlette:
    """Assemble the ASGI application.

    ``state`` is created per call rather than module-level, so two applications built in
    one process (which the tool-surface tests do) do not share readiness or pool state.
    """
    app_state = state if state is not None else AppState()

    db_manager: MultiTenantDatabaseManager | None = None
    platform_url = settings.platform_database_url.get_secret_value().strip()
    master_key = settings.encryption_master_key.get_secret_value().strip()

    if platform_url and master_key:
        db_manager = MultiTenantDatabaseManager(settings)
        static_verifier = StaticSecretVerifier(settings.secrets) if settings.secrets else None
        verifier: Any = NeonDatabaseTokenVerifier(
            platform_database_url=platform_url,
            encryption_master_key=master_key,
            db_manager=db_manager,
            static_verifier=static_verifier,
        )
        log.info("brandlocus_multi_tenant_auth_configured")
    else:
        verifier = StaticSecretVerifier(settings.secrets)

    audit_logger: PlatformAuditLogger | None = None
    if platform_url:
        audit_logger = PlatformAuditLogger(platform_url)

    mcp = create_mcp_server(
        settings,
        app_state,
        db_factory=db_factory,
        db_manager=db_manager,
        audit_logger=audit_logger,
    )

    app = mcp.streamable_http_app(
        streamable_http_path=settings.mcp_path,
        # Explicit, and not the 127.0.0.1 default: see the module docstring on HTTP 421.
        host=settings.mcp_host,
        transport_security=build_transport_security(settings),
        stateless_http=settings.mcp_stateless_http,
        json_response=settings.mcp_json_response,
    )

    if settings.mcp_auth_enabled:
        app.add_middleware(
            BearerAuthMiddleware,
            verifier=verifier,
            protected_path=settings.mcp_path,
            enabled=True,
        )
    else:
        # Not a warning to be tidy: an unauthenticated MCP endpoint exposes the database
        # to anyone who can reach the port, so it should be impossible to do by accident.
        log.warning(
            "auth_disabled",
            detail=(
                "MCP_AUTH_ENABLED is false, so /mcp is open to anyone who can reach this "
                "port. Only acceptable on a private network or for local development."
            ),
        )

    # Exposed for tests and for anything that needs to reach the server or its state
    # from the ASGI app. The MCP server object is otherwise unreachable once built,
    # because `streamable_http_app()` returns only the Starlette app.
    app.state.postgres_mcp = app_state
    app.state.mcp_server = mcp
    return app
