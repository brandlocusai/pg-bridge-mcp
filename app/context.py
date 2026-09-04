"""Per-request and per-application context (L4).

AppContext is what the MCP lifespan yields, so every tool receives it through
ctx.request_context.lifespan_context with full typing.

Multi-tenancy seam:
In Brandlocus Postgre MCP, resolve_database(app) dynamically selects the connection
pool corresponding to the authenticated developer's token.
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from app.config.settings import Capability, Settings
from app.db.execute import Limits
from app.sql.policy import SqlPolicy

if TYPE_CHECKING:
    from app.db.pool import Database


@dataclass(frozen=True)
class Principal:
    """Who is making the request.

    Holds developer identity and per-connection permissions.
    """

    kind: str = "static_secret"
    secret_index: int | None = None
    tenant_id: str | None = None
    token_id: str | None = None
    user_id: str | None = None
    connection_id: str | None = None
    connection_slug: str | None = None
    read_only: bool = True
    allowed_schemas: tuple[str, ...] = ()
    statement_timeout_ms: int = 15000
    max_result_rows: int = 500


@dataclass(frozen=True)
class ToolDeps:
    """Everything the tool implementations need, resolved once at startup.

    Passed explicitly into each register() function rather than read from a module
    global, so a test can build a server with a different policy in the same process.
    """

    settings: Settings
    policy: SqlPolicy
    limits: Limits
    capabilities: frozenset[Capability]

    @classmethod
    def from_settings(cls, settings: Settings, capabilities: frozenset[Capability]) -> ToolDeps:
        return cls(
            settings=settings,
            policy=SqlPolicy.from_settings(settings),
            limits=Limits.from_settings(settings),
            capabilities=capabilities,
        )

    @property
    def allowed_schemas(self) -> tuple[str, ...]:
        # If active developer has schema restrictions, use them
        active = current_principal.get()
        if active and active.allowed_schemas:
            return active.allowed_schemas
        return self.settings.allowed_schema_list


@dataclass
class AppContext:
    """The lifespan value handed to every tool."""

    db: Database
    settings: Settings
    deps: ToolDeps
    principal: Principal = field(default_factory=Principal)
    db_manager: Any = None


# Context variables bound per-request in the ASGI middleware pipeline
current_principal: ContextVar[Principal | None] = ContextVar("current_principal", default=None)
current_database: ContextVar[Database | None] = ContextVar("current_database", default=None)
current_client_ip: ContextVar[str | None] = ContextVar("current_client_ip", default=None)


def resolve_database(app: AppContext) -> Database:
    """Pick the database for this request.

    Dynamically returns the per-developer target database if in multi-tenant mode,
    falling back to the default database pool.
    """
    active = current_database.get()
    if active is not None:
        return active
    return app.db


def resolve_principal(app: AppContext) -> Principal:
    """Returns the active caller principal."""
    active = current_principal.get()
    if active is not None:
        return active
    return app.principal
