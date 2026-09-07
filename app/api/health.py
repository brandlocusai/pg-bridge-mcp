"""Health endpoints (L4/L7 boundary).

Exports handler *factories* and imports nothing from the MCP server, which registers
them. The dependency runs one way only, so there is no health <-> server cycle.

The split between the two probes is the important part, and it is not cosmetic:

* **``/health`` (liveness) never touches the database.** Docker restarts a container
  whose healthcheck fails. If liveness depended on an external database, a brief database
  outage would restart every replica, and they would all reconnect at once the moment it
  recovered — turning a short database blip into a longer outage plus a connection storm.
  Liveness answers only "is this process still working?".

* **``/health/ready`` (readiness) does check the database**, because that is what a load
  balancer should use to decide whether to route traffic here.

Both are unauthenticated: the SDK does not authenticate ``custom_route`` handlers, and a
container orchestrator has no way to present a bearer token. So the response bodies are
written as **public** documents — pool counters and coarse reason codes, never a host
name, role name, or raw database error.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse

from app.config.logging import get_logger
from app.config.settings import Settings
from app.lifecycle import AppState, ProbeResult
from app.version import build_info

log = get_logger(__name__)

Handler = Callable[[Request], Awaitable[JSONResponse]]

# A probe must not be able to hang the endpoint. Docker's healthcheck has its own
# timeout, but a probe that blocks on an unreachable database would hold a worker.
_PROBE_TIMEOUT_SECONDS = 1.0


def make_liveness(state: AppState, settings: Settings | None = None) -> Handler:
    """Build the ``/health`` handler.

    Deliberately cannot fail while the process is running: it reports build identity and
    uptime and returns 200. Anything that would make this return non-200 is something a
    restart cannot fix.
    """

    async def liveness(_request: Request) -> JSONResponse:
        is_multi_tenant = bool(
            settings
            and settings.platform_database_url.get_secret_value().strip()
            and settings.encryption_master_key.get_secret_value().strip()
        )
        return JSONResponse(
            {
                "status": "healthy",
                **build_info(),
                "uptime_seconds": round(state.uptime_seconds, 1),
                "mode": "multi-tenant" if is_multi_tenant else "standalone",
                # Surfaced here so a rolling deploy can tell "shutting down" from
                # "unhealthy" without consulting readiness.
                "draining": state.draining,
            }
        )

    return liveness


def make_readiness(state: AppState, settings: Settings) -> Handler:
    """Build the ``/health/ready`` handler.

    The probe result is cached for ``READINESS_CACHE_SECONDS``. Without caching, a Docker
    healthcheck plus a reverse proxy plus an uptime monitor can produce several probes a
    second, each acquiring a pooled connection — readiness checking would itself become a
    source of pool exhaustion.
    """

    async def readiness(_request: Request) -> JSONResponse:
        if state.draining:
            # Shutdown has begun. Reported before any database check so the proxy stops
            # routing here immediately, which is what makes a clean rolling deploy
            # possible.
            return _not_ready("draining", state, detail="server is shutting down")

        db = state.db
        if db is None or not state.ready:
            return _not_ready("starting", state, detail="the connection pool is not open yet")

        cached = state.last_probe
        if cached is not None and cached.is_fresh(settings.readiness_cache_seconds):
            probe = cached
        else:
            probe = await _run_probe(db)
            state.last_probe = probe

        if not probe.healthy:
            return _not_ready("database_unreachable", state, detail=probe.reason)

        if not db.read_only_verified:
            # The server's central safety claim could not be confirmed for this
            # deployment, so it should not receive traffic. See Database._verify_read_only_guard.
            return _not_ready(
                "read_only_guard_unverified",
                state,
                detail="the read-only guard could not be verified on the read pool",
            )

        return JSONResponse(
            {
                "status": "ready",
                **build_info(),
                "uptime_seconds": round(state.uptime_seconds, 1),
                "read_only": settings.read_only,
                "read_only_guard_verified": db.read_only_verified,
                "pools": db.stats(),
            }
        )

    return readiness


async def _run_probe(db: object) -> ProbeResult:
    """Run a bounded ``SELECT 1`` and record the outcome."""
    try:
        await asyncio.wait_for(
            db.healthcheck(timeout=_PROBE_TIMEOUT_SECONDS),  # type: ignore[attr-defined]
            timeout=_PROBE_TIMEOUT_SECONDS + 0.5,
        )
    except TimeoutError:
        return ProbeResult(False, "the database did not respond in time", time.monotonic())
    except Exception as exc:
        # Only the exception *type* is reported. The message could carry connection
        # details, and this endpoint is public.
        log.warning("readiness_probe_failed", exception=type(exc).__name__)
        return ProbeResult(False, "the database is not reachable", time.monotonic())
    return ProbeResult(True, None, time.monotonic())


def _not_ready(reason: str, state: AppState, *, detail: str | None = None) -> JSONResponse:
    """503 with a coarse, safe-to-publish reason."""
    body: dict[str, object] = {
        "status": "not_ready",
        "reason": reason,
        **build_info(),
        "uptime_seconds": round(state.uptime_seconds, 1),
    }
    if detail:
        body["detail"] = detail
    return JSONResponse(body, status_code=503)
