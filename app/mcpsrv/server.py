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

import json
import re
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from typing import Any, cast

from mcp.server.mcpserver import MCPServer
from mcp.server.subscriptions import InMemorySubscriptionBus, SubscriptionBus, ToolsListChanged
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.api.health import make_liveness, make_readiness
from app.config.logging import get_logger
from app.config.settings import Capability, Settings, enabled_capabilities
from app.context import AppContext, Principal, ToolDeps, current_principal
from app.db.manager import MultiTenantDatabaseManager
from app.db.pool import Database
from app.exceptions import FeatureDisabledError, ReadOnlyViolationError
from app.lifecycle import AppState
from app.mcpsrv.auth import BearerAuthMiddleware, NeonDatabaseTokenVerifier, StaticSecretVerifier
from app.mcpsrv.errors import ErrorTranslator, error_payload
from app.mcpsrv.middleware import (
    build_concurrency_limiter,
    build_request_logger,
    build_session_policy,
)
from app.observability.audit import PlatformAuditLogger
from app.observability.redact import Redactor
from app.platform.migrations import MigrationStore
from app.sql.policy import ddl_summary
from app.tools import backups as backup_tools
from app.tools import crud, database, diagnostics, migrations, query, schema, transaction
from app.tools.migrations import MIGRATION_TOOLS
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
    (Capability.WRITE, transaction.register),
    (Capability.WRITE, backup_tools.register),
    # Registered only in platform mode (it needs the control plane to review in), and
    # listed only for connections with reviewed migrations switched on.
    (Capability.WRITE, migrations.register),
)


def server_instructions(settings: Settings, deps: ToolDeps | None = None) -> str:
    """Guidance handed to the client once per session, at ``initialize``.

    Put here rather than repeated across 27 tool descriptions: this text is sent a single
    time per session, while tool descriptions are re-sent with every request. It is also
    where the *caller's* constraints belong.

    Built from the caller's live policy - the same ``SqlPolicy`` the guard enforces -
    rather than from this server's environment. In platform mode the environment says
    nothing about a developer's connection, which is how a writable connection used to be
    greeted with "PostgreSQL MCP server (read-only)". ``deps`` resolves the caller from
    the request context; without it the static-secret policy applies.
    """
    deps = deps or ToolDeps.from_settings(settings, enabled_capabilities(settings))
    policy = deps.policy
    principal = deps.principal
    ddl = ddl_summary(policy)

    mode = "read-only" if policy.read_only else "read-write"
    if ddl["enabled"]:
        mode += ", schema changes enabled"
    connection = f" - connection '{principal.connection_slug}'" if principal else ""
    lines = [
        f"PostgreSQL MCP server ({mode}){connection}.",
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
        f"  - results are capped at {deps.limits.max_rows} rows and "
        f"{deps.limits.max_bytes} bytes; check the 'truncated' field before drawing "
        "conclusions from a result set",
        f"  - queries are cancelled after {deps.statement_timeout_ms} ms",
        f"  - SQL longer than {policy.max_query_length} characters is refused",
        "  - one statement per call; chained statements are refused",
        "",
    ]

    if policy.read_only:
        lines.append(
            "This connection is read-only. INSERT, UPDATE, DELETE and DDL are refused by "
            "the SQL policy layer and also by PostgreSQL itself, which runs every query in "
            "a read-only transaction. Do not attempt writes."
        )
    else:
        lines += [
            "Writes are enabled. Prefer insert_rows / update_rows / delete_rows over raw "
            "SQL: they validate identifiers, bind values as parameters, and refuse an "
            "unscoped UPDATE or DELETE unless all_rows=true is passed on purpose.",
            "",
            "Changing or deleting many rows safely:",
            "  - execute_transaction runs several statements all-or-nothing; dry_run=true "
            "executes them, reports per-statement counts, triggers that fire and FK "
            "cascades, then rolls back. Commit the same list afterwards.",
            "  - delete_rows(backup=true) first copies the rows, and the rows ON DELETE "
            "CASCADE will remove, into a private backup; batch_size spreads a large delete "
            "over batches. restore_backup puts a backup back (dry_run first: it names the "
            "triggers restoring will fire). backup_rows / backup_query take a backup alone.",
            f"  - write tools accept statement_timeout_ms up to "
            f"{deps.max_statement_timeout_ms} ms.",
            "  - a table you create in a schema an HTTP API serves (e.g. Supabase's public) "
            "gets row level security enabled automatically; the response says so.",
        ]
        if principal is not None and principal.migrations_enabled:
            lines += [
                "",
                "Reviewed migrations are enabled. For changes the SQL guard refuses "
                "(functions, policies, DO blocks, extensions): propose_migration(name, sql) "
                "checks and dry-runs the whole file, then an administrator reviews it in the "
                "dashboard; after approval, apply_migration(migration_id) runs it exactly as "
                "approved, in one transaction. GRANT/REVOKE, roles, ALTER SYSTEM, default "
                "privileges, ownership, COPY and transaction control are refused even there.",
            ]
            if principal.migrations_auto_approved:
                lines.append(
                    "  - This connection skips admin review: propose_migration approves the "
                    "file at once. Check its dry run, then call apply_migration right away."
                )
        if ddl["enabled"]:
            alter_forms = cast("list[str]", ddl["alter"])
            lines += [
                "",
                "Schema changes (DDL) are enabled:",
                f"  - {ddl['create_drop']}",
                f"  - {ddl['create_drop_schema']}",
                "  - ALTER, one action per statement, in these forms only:",
                *(f"      {form}" for form in alter_forms),
            ]
        else:
            lines.append("Schema changes (CREATE, ALTER, DROP) are not enabled.")
    lines.append(
        "Never permitted, whatever the connection allows: "
        + "; ".join(cast("list[str]", ddl["never_permitted"]))
        + "."
    )

    schemas = deps.allowed_schemas
    lines += [
        "",
        (
            f"Schemas you can use: {summarize_schemas(schemas)}."
            if schemas
            else "Every non-system schema is accessible."
        ),
        "pg_catalog and information_schema can be queried with SELECT whatever the "
        "schema list says (PostgreSQL filters them by your privileges); catalogs holding "
        "credentials or sampled data, such as pg_authid and pg_statistic, cannot.",
    ]

    if principal is not None:
        lines += [
            "",
            "These permissions are set by an administrator and can change while you are "
            "connected. When they do, the server sends notifications/tools/list_changed; "
            "database_info always shows what is in force now.",
        ]

    lines += [
        "",
        "Errors are returned as JSON with a stable 'error' code (for example "
        "query_timeout, read_only_violation, undefined_table, dangerous_statement) and a "
        "'retryable' flag. Branch on the code, not the message text. retryable=false "
        "means the identical call will fail the same way: change the request (or ask for "
        "a permission) rather than resending it, and do not rewrite SQL that the error "
        "does not blame. retryable=true means the same call may succeed if repeated.",
    ]
    return "\n".join(lines)


_TEMP_SCHEMA = re.compile(r"pg_(toast_)?temp_\d+\Z")


def summarize_schemas(schemas: tuple[str, ...], *, limit: int = 30) -> str:
    """A schema list short enough to read: per-session temporary schemas are counted,
    not listed, and a long list is cut off with a count."""
    temporary = [s for s in schemas if _TEMP_SCHEMA.match(s)]
    named = [s for s in schemas if not _TEMP_SCHEMA.match(s)]
    text = ", ".join(named[:limit])
    if len(named) > limit:
        text += f" and {len(named) - limit} more"
    if temporary:
        text += f" (plus {len(temporary)} temporary schemas)"
    return text


WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "insert_rows",
        "update_rows",
        "delete_rows",
        "execute_transaction",
        "backup_rows",
        "backup_query",
        "list_backups",
        "restore_backup",
    }
)


class DynamicMCPServer(MCPServer[Any]):
    """MCPServer whose tools/list follows the caller's effective permissions.

    Write tools are hidden from read-only callers; the reviewed-migration tools from any
    caller whose connection does not have them switched on.
    """

    def __init__(self, *args: Any, default_read_only: bool = True, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._default_read_only = default_read_only

    def _hidden(self) -> frozenset[str]:
        principal = current_principal.get()
        is_read_only = principal.read_only if principal is not None else self._default_read_only
        hidden: set[str] = set()
        if is_read_only:
            hidden |= WRITE_TOOLS
        if principal is None or not principal.migrations_enabled:
            hidden |= MIGRATION_TOOLS
        return frozenset(hidden)

    async def list_tools(self) -> list[Any]:
        tools = await super().list_tools()
        hidden = self._hidden()
        return [t for t in tools if t.name not in hidden]

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Any = None,
    ) -> Any:
        if name in self._hidden():
            from mcp.types import CallToolResult, TextContent

            if name in MIGRATION_TOOLS and name not in WRITE_TOOLS:
                payload = error_payload(
                    FeatureDisabledError.code,
                    f"Tool '{name}' is not available: reviewed migrations are not enabled "
                    "for this database connection.",
                )
            else:
                payload = error_payload(
                    ReadOnlyViolationError.code,
                    f"Tool '{name}' is not available: this database connection is read-only.",
                )
            return CallToolResult(
                content=[TextContent(type="text", text=json.dumps(payload))],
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
    subscriptions: SubscriptionBus | None = None,
    migration_store: MigrationStore | None = None,
) -> MCPServer:
    """Build the MCP server: lifespan, middleware, and the enabled tools.

    Args:
        settings: Validated configuration.
        state: Per-application state, updated by the lifespan so the health endpoints
            can see the pool.
        db_factory: Test seam. When given, called instead of ``Database.create`` so a
            fake database can be injected without a live PostgreSQL.
        db_manager: Optional multi-tenant pool manager for Brandlocus multi-connection
            routing.
        audit_logger: Optional audit logger for persisting telemetry to Neon.
        subscriptions: The bus ``tools/list_changed`` events travel on to 2026-07-28
            clients. Shared with the token verifier, which publishes permission changes.
        migration_store: Where reviewed migrations are proposed and approved. Defaults to
            the platform database's ``mcp_migrations`` in platform mode; tests pass their
            own.
    """
    bus = subscriptions if subscriptions is not None else InMemorySubscriptionBus()
    capabilities = enabled_capabilities(settings)
    if db_manager is not None or settings.platform_database_url.get_secret_value().strip():
        # In platform mode each connection declares read-only or read-write. Register both
        # READ and WRITE so write tools exist for writable callers; each caller's
        # permissions are checked per request by deps.policy and Database.
        capabilities = capabilities | frozenset({Capability.WRITE})

    deps = ToolDeps.from_settings(settings, capabilities)
    platform_url = settings.platform_database_url.get_secret_value().strip()
    if migration_store is None and platform_url:
        migration_store = MigrationStore(platform_url)
    deps.migration_store = migration_store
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
        # The static-secret text; build_session_policy replaces it per caller.
        instructions=server_instructions(settings),
        lifespan=lifespan,
        default_read_only=settings.read_only,
        subscriptions=bus,
        # Outermost first. Logging wraps the limiter so a rejected request is still
        # recorded with its timing and outcome.
        middleware=[
            build_request_logger(log_sql=settings.log_sql, audit_logger=audit_logger),
            build_session_policy(
                instructions=lambda: server_instructions(settings, deps),
                subscriptions=bus,
            ),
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

    bus = InMemorySubscriptionBus()

    async def tools_changed(_principal: Principal) -> None:
        await bus.publish(ToolsListChanged())

    if platform_url and master_key:
        db_manager = MultiTenantDatabaseManager(settings)
        static_verifier = StaticSecretVerifier(settings.secrets) if settings.secrets else None
        verifier: Any = NeonDatabaseTokenVerifier(
            platform_database_url=platform_url,
            encryption_master_key=master_key,
            db_manager=db_manager,
            static_verifier=static_verifier,
            on_policy_change=tools_changed,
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
        subscriptions=bus,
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
