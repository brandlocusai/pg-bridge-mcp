"""MCP-level middleware: request logging and a concurrency cap (L6).

``ServerMiddleware`` in the SDK is just ``async (ctx, call_next) -> result``, running
inside the protocol layer, so it sees every inbound message — ``initialize``,
``tools/list``, ``tools/call`` and notifications — with the method name and raw params
available. That makes it the right place for cross-cutting concerns that need to know
*which tool* is running, which HTTP middleware cannot see (a single HTTP request carries
JSON-RPC messages).
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import structlog
from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.shared.exceptions import MCPError

from app.config.logging import get_logger

log = get_logger(__name__)

# JSON-RPC "server error" range. Used for the concurrency rejection, which is a
# transport-level refusal rather than a tool failure.
_SERVER_BUSY = -32000


def build_request_logger(*, log_sql: bool) -> Any:
    """Structured logging for every MCP message.

    Emits one line per request with the fields §19 asks for: a request id, the tool
    name, elapsed time and the outcome. A failure arrives here as a raised exception, so
    timing and outcome are recorded for failures too, not only successes.

    Tool *arguments* are never logged. They routinely contain SQL, and SQL routinely
    contains data — a ``WHERE email = '...'`` is personal data in a log file. The SQL
    text is logged only when ``LOG_SQL`` is on, and even then through the redactor.
    """

    async def request_logger(
        ctx: ServerRequestContext[Any, Any], call_next: CallNext
    ) -> HandlerResult:
        request_id = str(uuid.uuid4())
        tool_name = _tool_name(ctx)

        # contextvars, so every log line emitted deeper in the call - including from the
        # database layer - carries the same request id without being passed down.
        structlog.contextvars.bind_contextvars(
            request_id=request_id,
            mcp_method=ctx.method,
            **({"mcp_tool": tool_name} if tool_name else {}),
        )
        started = time.perf_counter()

        try:
            result = await call_next(ctx)
        except Exception as exc:
            log.warning(
                "mcp_request_failed",
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
                outcome="error",
                exception=type(exc).__name__,
            )
            raise
        else:
            log.info(
                "mcp_request",
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
                outcome="success",
                row_count=_row_count(result),
            )
            return result
        finally:
            structlog.contextvars.unbind_contextvars(
                "request_id", "mcp_method", "mcp_tool"
            )

    return request_logger


def build_concurrency_limiter(max_concurrent: int) -> Any:
    """Cap simultaneous tool executions.

    Necessary because a single shared bearer secret means one client can open many
    sessions, and each concurrent tool call holds a database connection. Without a cap,
    over-subscription surfaces as connection-acquire timeouts deep in asyncpg — an opaque
    failure that looks like a database problem. With it, the server says plainly that it
    is at capacity.

    Only ``tools/call`` is limited. Throttling ``initialize`` or ``tools/list`` would
    make a client's handshake fail under load while doing nothing to protect the pool,
    since those touch no connection.
    """
    # Created lazily: a Semaphore binds to the running event loop, and this function is
    # called at import/build time, potentially before the loop exists.
    semaphore: Any = None

    async def concurrency_limiter(
        ctx: ServerRequestContext[Any, Any], call_next: CallNext
    ) -> HandlerResult:
        nonlocal semaphore

        if ctx.method != "tools/call":
            return await call_next(ctx)

        if semaphore is None:
            import asyncio

            semaphore = asyncio.Semaphore(max_concurrent)

        if semaphore.locked():
            # Refuse rather than queue. A queued agent request just waits until its own
            # client-side timeout, so an immediate, explicit refusal is more useful and
            # keeps the failure attributable to this server rather than to the database.
            log.warning("concurrency_limit_reached", limit=max_concurrent)
            raise MCPError(
                _SERVER_BUSY,
                f"This server is at its concurrency limit of {max_concurrent} "
                "simultaneous tool calls. Retry shortly.",
            )

        async with semaphore:
            return await call_next(ctx)

    return concurrency_limiter


def _tool_name(ctx: ServerRequestContext[Any, Any]) -> str | None:
    """Read the tool name out of raw, unvalidated params.

    Middleware runs before params validation, so ``ctx.params`` may be any shape at all -
    including a non-dict from a malformed request. Hence the defensive access: a logging
    layer must never be the thing that raises.
    """
    if ctx.method != "tools/call":
        return None
    params = ctx.params
    if isinstance(params, dict):
        name = params.get("name")
        if isinstance(name, str):
            return name
    return None


def _row_count(result: Any) -> int | None:
    """Best-effort row count for the log line, for §19's ``row_count`` field."""
    if isinstance(result, dict):
        for key in ("row_count", "count"):
            value = result.get(key)
            if isinstance(value, int):
                return value
    return None
