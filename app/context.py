"""Per-request and per-application context (L4).

``AppContext`` is what the MCP lifespan yields, so every tool receives it through
``ctx.request_context.lifespan_context`` with full typing.

**On multi-tenancy** (the §18 requirement): the seam is :func:`resolve_database`, not a
``TenantContext`` threaded through every signature. Today it returns the single shared
``Database``. Adding tenancy later means changing this one function to select a pool (or
set a role, or apply an RLS session variable) from the authenticated principal — the 27
tool implementations do not change, because none of them reaches for a pool directly.

A ``TenantContext`` object with exactly one possible value would have to be added to
every tool signature and every test fixture while carrying no information, so it is
deliberately not here yet.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from app.config.settings import Capability, Settings
from app.db.execute import Limits
from app.sql.policy import SqlPolicy

if TYPE_CHECKING:
    from app.db.pool import Database


@dataclass(frozen=True)
class Principal:
    """Who is making the request.

    With a shared bearer secret every caller is the same principal, and the only useful
    fact is *which* secret they presented (relevant during a rotation). This is the type
    that grows a ``tenant_id`` when tenancy arrives.
    """

    kind: str = "static_secret"
    secret_index: int | None = None
    tenant_id: str | None = None


@dataclass(frozen=True)
class ToolDeps:
    """Everything the tool implementations need, resolved once at startup.

    Passed explicitly into each ``register()`` function rather than read from a module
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
        return self.settings.allowed_schema_list


@dataclass
class AppContext:
    """The lifespan value handed to every tool."""

    db: Database
    settings: Settings
    deps: ToolDeps
    principal: Principal = field(default_factory=Principal)


def resolve_database(app: AppContext) -> Database:
    """Pick the database for this request.

    The multi-tenancy seam. Single-pool today; the signature already takes the whole
    context so a tenant-aware implementation has the principal available without any
    caller changing.
    """
    return app.db
