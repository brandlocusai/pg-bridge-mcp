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
from app.exceptions import InvalidArgumentError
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
    allow_ddl: bool = False
    enable_dangerous_tools: bool = False
    max_statement_timeout_ms: int | None = None
    """The most a write call may ask for; ``None`` means ``statement_timeout_ms``."""
    api_exposed_schemas: tuple[str, ...] = ()
    """Schemas the administrator says an HTTP API serves; empty means detect them."""
    allow_migrations: bool = False
    """The connection's "Allow reviewed migrations" switch."""
    auto_approve_migrations: bool = False
    """The connection's "Skip admin approval" switch for migrations."""

    @property
    def migrations_enabled(self) -> bool:
        """Reviewed migrations need a writable connection as well as their own switch."""
        return self.allow_migrations and not self.read_only

    @property
    def migrations_auto_approved(self) -> bool:
        """A proposed migration is approved at once, with no administrator review."""
        return self.migrations_enabled and self.auto_approve_migrations

    @property
    def ddl_enabled(self) -> bool:
        """DDL needs a writable connection and both of its switches, like the env flags."""
        return not self.read_only and self.allow_ddl and self.enable_dangerous_tools

    def policy_fingerprint(self) -> tuple[object, ...]:
        """Everything an administrator can change that alters what this caller may do.

        Compared across requests to notice a permission change mid-session, which is what
        triggers ``notifications/tools/list_changed``.
        """
        return (
            self.connection_id,
            self.read_only,
            self.ddl_enabled,
            self.enable_dangerous_tools,
            self.allowed_schemas,
            self.statement_timeout_ms,
            self.max_statement_timeout_ms,
            self.api_exposed_schemas,
            self.migrations_enabled,
            self.migrations_auto_approved,
        )


class ToolDeps:
    """Everything the tool implementations need, resolved dynamically per caller.

    Passed explicitly into each register() function rather than read from a module
    global, so a test can build a server with a different policy in the same process.
    """

    def __init__(
        self,
        settings: Settings,
        policy: SqlPolicy,
        limits: Limits,
        capabilities: frozenset[Capability],
    ) -> None:
        self.settings = settings
        self._static_policy = policy
        self.limits = limits
        self.capabilities = capabilities
        # The platform's reviewed-migration store (app/platform/migrations.py); set by
        # create_mcp_server in platform mode, None in standalone mode.
        self.migration_store: Any = None

    @classmethod
    def from_settings(cls, settings: Settings, capabilities: frozenset[Capability]) -> ToolDeps:
        return cls(
            settings=settings,
            policy=SqlPolicy.from_settings(settings),
            limits=Limits.from_settings(settings),
            capabilities=capabilities,
        )

    @property
    def policy(self) -> SqlPolicy:
        active = current_principal.get()
        if active is not None:
            is_read_only = active.read_only
            schemas = active.allowed_schemas or self.settings.allowed_schema_list
            return SqlPolicy(
                read_only=is_read_only,
                allow_dml=not is_read_only,
                # Per connection, never from the server-wide flags: the dashboard is
                # where an administrator grants DDL, and the env flags would otherwise
                # grant it to every writable connection at once, invisibly.
                allow_ddl=active.ddl_enabled,
                max_query_length=self._static_policy.max_query_length,
                allowed_schemas=tuple(schemas or ()),
                platform_managed=True,
                reserved_schemas=(self.settings.managed_backup_schema,),
            )
        return self._static_policy

    @property
    def principal(self) -> Principal | None:
        """The platform caller for this request, or ``None`` for a static-secret caller."""
        return current_principal.get()

    @property
    def allowed_schemas(self) -> tuple[str, ...]:
        # If active developer has schema restrictions, use them
        active = current_principal.get()
        if active and active.allowed_schemas:
            return active.allowed_schemas
        return self.settings.allowed_schema_list

    # The effective values for the caller, which is what an agent needs to see: in
    # platform mode the server's own settings say nothing about a developer's connection.

    @property
    def read_only(self) -> bool:
        active = current_principal.get()
        return active.read_only if active is not None else self.settings.read_only

    @property
    def ddl_enabled(self) -> bool:
        policy = self.policy
        return policy.allow_ddl and not policy.read_only

    @property
    def dangerous_tools_enabled(self) -> bool:
        active = current_principal.get()
        if active is not None:
            return active.enable_dangerous_tools
        return self.settings.enable_dangerous_tools

    @property
    def statement_timeout_ms(self) -> int:
        active = current_principal.get()
        if active is not None:
            return active.statement_timeout_ms
        return self.settings.statement_timeout_ms

    @property
    def max_statement_timeout_ms(self) -> int:
        """The ceiling for a write call's ``statement_timeout_ms`` argument.

        Never below the default timeout: an unset maximum means calls may shorten the
        timeout but not extend it, which is how the server behaved before the argument.
        """
        active = current_principal.get()
        if active is not None:
            ceiling = active.max_statement_timeout_ms
        else:
            ceiling = self.settings.max_statement_timeout_ms
        return max(ceiling or 0, self.statement_timeout_ms)

    def write_timeout_ms(self, requested: int | None) -> int | None:
        """Validate a per-call write timeout against the administrator's maximum.

        Returns ``None`` when nothing was requested, so the session default applies.
        Refuses rather than clamps: a silently shortened timeout would surface later as
        an unexplained query_timeout.
        """
        if requested is None:
            return None
        ceiling = self.max_statement_timeout_ms
        if requested > ceiling:
            raise InvalidArgumentError(
                f"statement_timeout_ms={requested} exceeds this connection's maximum of "
                f"{ceiling} ms. Ask for at most {ceiling}, split the work (delete_rows "
                "accepts batch_size), or ask an administrator to raise the maximum."
            )
        return requested

    @property
    def api_exposed_schemas(self) -> tuple[str, ...]:
        """Schemas declared API-exposed by configuration; empty means detect them."""
        active = current_principal.get()
        if active is not None and active.api_exposed_schemas:
            return active.api_exposed_schemas
        return self.settings.api_exposed_schema_list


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
