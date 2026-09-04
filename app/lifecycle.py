"""Shared application state for health probes and shutdown (L4).

``/health`` and ``/health/ready`` are Starlette routes; the connection pool is created
inside the MCP server's lifespan, which hands its value to *tools*. Something has to
bridge the two, and this is it.

``AppState`` is created inside ``build_app()`` and closed over by the health handlers, so
it is scoped to one application instance rather than being a module-level global. Two
servers in the same test process therefore do not interfere with each other, and a test
can assert that readiness is false before startup has run.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.db.pool import Database


@dataclass
class ProbeResult:
    """A cached readiness probe outcome."""

    healthy: bool
    reason: str | None
    checked_at: float

    def is_fresh(self, ttl: float) -> bool:
        return (time.monotonic() - self.checked_at) < ttl


@dataclass
class AppState:
    """Mutable, per-application runtime state.

    ``draining`` exists so that shutdown has an observable first step. On SIGTERM we want
    the reverse proxy to stop routing new requests *before* the pool closes; flipping this
    makes ``/health/ready`` return 503 while in-flight work finishes, which is what turns
    a rolling deploy into a zero-error one.
    """

    db: Database | None = None
    ready: bool = False
    draining: bool = False
    started_at: float = field(default_factory=time.monotonic)
    last_probe: ProbeResult | None = None

    def mark_ready(self, db: Database) -> None:
        self.db = db
        self.ready = True
        self.draining = False

    def mark_draining(self) -> None:
        self.ready = False
        self.draining = True
        # Discard the cached probe so a request arriving during the drain window gets a
        # fresh (failing) answer rather than a stale success.
        self.last_probe = None

    @property
    def uptime_seconds(self) -> float:
        return time.monotonic() - self.started_at
