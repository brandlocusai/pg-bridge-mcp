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
from app.context import current_client_ip, current_principal
from app.observability.audit import PlatformAuditLogger

log = get_logger(__name__)

# JSON-RPC "server error" range. Used for the concurrency rejection, which is a
# transport-level refusal rather than a tool failure.
_SERVER_BUSY = -32000


def build_request_logger(
    *, log_sql: bool, audit_logger: PlatformAuditLogger | None = None
) -> Any:
    """Structured logging and Neon audit persistence for every MCP message.

    Emits one line per request with a request id, the tool name, elapsed time,
    and the outcome. Also feeds PlatformAuditLogger so all developer executions
    are queryable in the Brandlocus Admin UI.
    """

    async def request_logger(
        ctx: ServerRequestContext[Any, Any], call_next: CallNext
    ) -> HandlerResult:
        request_id = str(uuid.uuid4())
        tool_name = _tool_name(ctx)
        sql_fingerprint = _extract_sql_fingerprint(tool_name, ctx.params)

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
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            log.warning(
                "mcp_request_failed",
                duration_ms=duration_ms,
                outcome="error",
                exception=type(exc).__name__,
            )
            if audit_logger and tool_name:
                p = current_principal.get()
                ip = current_client_ip.get()
                err_type = type(exc).__name__
                status = (
                    "policy_violation"
                    if ("policy" in err_type.lower() or "forbidden" in err_type.lower())
                    else ("timeout" if "timeout" in err_type.lower() else "error")
                )
                audit_logger.record(
                    token_id=p.token_id if p else None,
                    user_id=p.user_id if p else None,
                    connection_id=p.connection_id if p else None,
                    tool_name=tool_name,
                    sql_fingerprint=sql_fingerprint,
                    status=status,
                    duration_ms=int(duration_ms),
                    rows_returned=None,
                    error_code=err_type,
                    client_ip=ip,
                )
            raise
        else:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            rows = _row_count(result)
            log.info(
                "mcp_request",
                duration_ms=duration_ms,
                outcome="success",
                row_count=rows,
            )
            if audit_logger and tool_name:
                p = current_principal.get()
                ip = current_client_ip.get()
                audit_logger.record(
                    token_id=p.token_id if p else None,
                    user_id=p.user_id if p else None,
                    connection_id=p.connection_id if p else None,
                    tool_name=tool_name,
                    sql_fingerprint=sql_fingerprint,
                    status="success",
                    duration_ms=int(duration_ms),
                    rows_returned=rows,
                    error_code=None,
                    client_ip=ip,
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
    """Read the tool name out of raw, unvalidated params."""
    if ctx.method != "tools/call":
        return None
    params = ctx.params
    if isinstance(params, dict):
        name = params.get("name")
        if isinstance(name, str):
            return name
    return None


def _extract_sql_fingerprint(tool_name: str | None, params: Any) -> str | None:
    """Extract SQL text or human-readable operation description for the audit trail."""
    if not tool_name:
        return None
    if not isinstance(params, dict):
        return tool_name

    args = params.get("arguments")
    if not isinstance(args, dict):
        args = params

    if tool_name == "execute_sql":
        sql = args.get("sql")
        if sql and isinstance(sql, str):
            return sql.strip()[:1000]
        return "execute_sql"
    elif tool_name in ("read_table", "query_table"):
        table = args.get("table", "table")
        schema = args.get("schema", "public")
        return f"SELECT FROM {schema}.{table}"
    elif tool_name == "describe_table":
        table = args.get("table", "table")
        schema = args.get("schema", "public")
        return f"DESCRIBE {schema}.{table}"
    elif tool_name in ("insert_rows", "update_rows", "delete_rows"):
        table = args.get("table", "table")
        schema = args.get("schema", "public")
        return f"{tool_name.upper()} {schema}.{table}"
    elif tool_name == "list_tables":
        schema = args.get("schema", "all")
        return f"LIST TABLES ({schema})"
    elif tool_name == "list_schemas":
        return "LIST SCHEMAS"
    return tool_name


def _row_count(result: Any) -> int | None:
    """Best-effort row count for the log line, for §19's ``row_count`` field."""
    if isinstance(result, dict):
        for key in ("row_count", "count", "affected_rows"):
            value = result.get(key)
            if isinstance(value, int):
                return value
        if "rows" in result and isinstance(result["rows"], list):
            return len(result["rows"])
    elif isinstance(result, list):
        return len(result)
    return None

