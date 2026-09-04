"""Process entry point (L7).

Two responsibilities: turn configuration errors into a readable message and a non-zero
exit code, and run uvicorn with the signal handling a container needs.

On graceful shutdown (§22): uvicorn installs SIGTERM/SIGINT handlers, stops accepting
new connections, waits up to ``timeout_graceful_shutdown`` for in-flight requests, then
runs the Starlette lifespan shutdown — which exits the MCP session manager, which exits
our lifespan, which flips readiness to draining and closes the pool with a bounded
timeout. The Dockerfile uses exec-form ``CMD`` so this process is PID 1 and actually
receives the signal; without that, Docker would send SIGTERM to a shell and kill us with
SIGKILL ten seconds later.
"""

from __future__ import annotations

import sys

from app.config.logging import configure_logging, get_logger
from app.config.settings import Settings, load_settings
from app.exceptions import ConfigurationError
from app.mcpsrv.server import build_app
from app.version import VERSION

# Extra headroom beyond the query timeout, so a request that is already running against
# the database gets a chance to finish before the pool is torn out from under it.
_SHUTDOWN_HEADROOM_SECONDS = 5


def create_app() -> object:
    """ASGI factory, for running under an external server.

    Usable as ``uvicorn app.main:create_app --factory``.
    """
    settings = load_settings()
    configure_logging(settings)
    return build_app(settings)


def main() -> int:
    """Console entry point. Returns a process exit code."""
    try:
        settings = load_settings()
    except ConfigurationError as exc:
        # Written to stderr rather than logged: logging is not configured yet, and this
        # is the message an operator reads in the Dockploy deploy log when a variable is
        # missing, so it must be plain and complete.
        print(f"FATAL: {exc.message}", file=sys.stderr)
        print(
            "\nSee .env.example for the full list of variables. In Dockploy, set these "
            "under the application's Environment tab.",
            file=sys.stderr,
        )
        return 2

    configure_logging(settings)
    log = get_logger(__name__)

    app = build_app(settings)
    _log_startup(log, settings)

    import uvicorn

    config = uvicorn.Config(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level=settings.log_level.lower(),
        # Our structlog handler already renders these; uvicorn's own formatters are
        # disabled in configure_logging so nothing is printed twice.
        log_config=None,
        access_log=False,
        timeout_graceful_shutdown=int(
            settings.shutdown_grace_seconds + settings.query_timeout_seconds
        )
        + _SHUTDOWN_HEADROOM_SECONDS,
        # Trust the reverse proxy's forwarded headers so client IPs in logs are the real
        # ones rather than the proxy's. Dockploy always fronts this server.
        proxy_headers=True,
        forwarded_allow_ips="*",
    )
    server = uvicorn.Server(config)
    server.run()
    return 0


def _log_startup(log: object, settings: Settings) -> None:
    """Record the effective configuration.

    Only names and non-secret values: never the DSN or the secret. This is the log line
    that answers "what is this deployment actually configured to do?", which is the first
    question when something behaves unexpectedly in production.
    """
    log.info(  # type: ignore[attr-defined]
        "starting",
        version=VERSION,
        host=settings.mcp_host,
        port=settings.mcp_port,
        mcp_path=settings.mcp_path,
        read_only=settings.read_only,
        auth_enabled=settings.mcp_auth_enabled,
        secrets_configured=len(settings.secrets),
        dangerous_tools=settings.enable_dangerous_tools,
        allow_ddl=settings.allow_ddl,
        allowed_schemas=list(settings.allowed_schema_list) or "all-non-system",
        pool_min=settings.database_pool_min_size,
        pool_max=settings.database_pool_max_size,
        max_concurrent_requests=settings.max_concurrent_requests,
        max_result_rows=settings.max_result_rows,
        max_result_bytes=settings.max_result_bytes,
        statement_timeout_ms=settings.statement_timeout_ms,
        query_timeout_seconds=settings.query_timeout_seconds,
        stateless_http=settings.mcp_stateless_http,
        dns_rebinding_protection=bool(
            settings.allowed_host_list or settings.allowed_origin_list
        ),
        pgbouncer_transaction_mode=settings.pgbouncer_transaction_mode,
        log_sql=settings.log_sql,
    )


if __name__ == "__main__":
    raise SystemExit(main())
