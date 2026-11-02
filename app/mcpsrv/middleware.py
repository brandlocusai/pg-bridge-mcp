"""MCP-level middleware: request logging and a concurrency cap (L6).

``ServerMiddleware`` in the SDK is just ``async (ctx, call_next) -> result``, running
inside the protocol layer, so it sees every inbound message — ``initialize``,
``tools/list``, ``tools/call`` and notifications — with the method name and raw params
available. That makes it the right place for cross-cutting concerns that need to know
*which tool* is running, which HTTP middleware cannot see (a single HTTP request carries
JSON-RPC messages).
"""

from __future__ import annotations

import json
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

import structlog
from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.subscriptions import SubscriptionBus, ToolsListChanged
from mcp.shared.exceptions import MCPError
from mcp.types import ToolListChangedNotification
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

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
            status, error_code, rows = tool_outcome(result)
            log.info(
                "mcp_request",
                duration_ms=duration_ms,
                outcome=status,
                row_count=rows,
                **({"error_code": error_code} if error_code else {}),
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
                    status=status,
                    duration_ms=int(duration_ms),
                    rows_returned=rows,
                    error_code=error_code,
                    client_ip=ip,
                    details=audit_details(result),
                )
            return result
        finally:
            structlog.contextvars.unbind_contextvars(
                "request_id", "mcp_method", "mcp_tool"
            )

    return request_logger


def build_session_policy(
    *,
    instructions: Callable[[], str],
    subscriptions: SubscriptionBus,
    max_sessions: int = 10_000,
) -> Any:
    """Keep what a client is told in step with the caller's live permissions.

    Two jobs, both because an administrator can change a connection while an agent is
    connected to it:

    * ``initialize`` / ``server/discover`` get instructions built for *this* caller
      (``instructions`` reads the request's principal), and the handshake advertises
      ``tools.listChanged``. The SDK otherwise sends one process-wide text, which told a
      read-write connection it was talking to a read-only server.
    * When a request in a session arrives with a different policy than that session last
      saw, ``notifications/tools/list_changed`` goes out before the request is handled, so
      the client re-lists and picks up (or drops) the write tools. The session id is the
      key; a 2026-07-28 client with no session is reached through ``subscriptions``
      instead, which the token verifier also publishes to when it sees the change.
    """
    seen: OrderedDict[str, tuple[object, ...]] = OrderedDict()

    def remember(session_id: str, fingerprint: tuple[object, ...]) -> tuple[object, ...] | None:
        previous = seen.pop(session_id, None)
        seen[session_id] = fingerprint
        while len(seen) > max_sessions:
            seen.popitem(last=False)
        return previous

    async def session_policy(
        ctx: ServerRequestContext[Any, Any], call_next: CallNext
    ) -> HandlerResult:
        if ctx.method in ("initialize", "server/discover"):
            result: HandlerResult = _personalise(ctx.method, await call_next(ctx), instructions())
            return result

        principal = current_principal.get()
        session_id = _session_id(ctx)
        if principal is not None and session_id is not None:
            fingerprint = principal.policy_fingerprint()
            previous = remember(session_id, fingerprint)
            # tools/list already answers with the current set, so it needs no notice.
            if previous is not None and previous != fingerprint and ctx.method != "tools/list":
                log.info("session_policy_changed", connection_id=principal.connection_id)
                await _announce_tools_changed(ctx, subscriptions)
        return await call_next(ctx)

    return session_policy


def _personalise(method: str, result: Any, text: str) -> Any:
    if not isinstance(result, dict):
        return result
    personalised = dict(result)
    personalised["instructions"] = text
    capabilities = personalised.get("capabilities")
    if method == "initialize" and isinstance(capabilities, dict):
        tools = capabilities.get("tools")
        if isinstance(tools, dict):
            personalised["capabilities"] = {**capabilities, "tools": {**tools, "listChanged": True}}
    return personalised


def _session_id(ctx: ServerRequestContext[Any, Any]) -> str | None:
    headers = getattr(ctx.request, "headers", None)
    if headers is None:
        return None
    value = headers.get("mcp-session-id")
    return str(value) if value else None


async def _announce_tools_changed(
    ctx: ServerRequestContext[Any, Any], subscriptions: SubscriptionBus
) -> None:
    """Send tools/list_changed the way this connection's protocol era delivers it.

    Never allowed to fail the request it rides on: a client that cannot receive the
    notice still gets a correct answer to what it asked, and database_info is current.
    """
    try:
        if ctx.protocol_version in MODERN_PROTOCOL_VERSIONS:
            await subscriptions.publish(ToolsListChanged())
        else:
            # Request-scoped, so it travels on this POST's response stream, which the
            # client is certainly reading, rather than a GET stream it may not have open.
            await ctx.session.send_notification(
                ToolListChangedNotification(), related_request_id=ctx.request_id
            )
    except Exception as exc:
        log.warning("tools_list_changed_not_sent", error=type(exc).__name__)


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
            return str(sql).strip()[:1000]
        return "execute_sql"
    elif tool_name in ("read_table", "query_table"):
        table = args.get("table", "table")
        schema = args.get("schema", "public")
        return f"SELECT FROM {schema}.{table}"
    elif tool_name == "describe_table":
        table = args.get("table", "table")
        schema = args.get("schema", "public")
        return f"DESCRIBE {schema}.{table}"
    elif tool_name in ("insert_rows", "update_rows", "delete_rows", "backup_rows"):
        table = args.get("table", "table")
        schema = args.get("schema", "public")
        flags = [
            label
            for key, label in (("backup", "backup"), ("dry_run", "dry run"))
            if args.get(key) is True
        ]
        if args.get("batch_size"):
            flags.append(f"batches of {args['batch_size']}")
        suffix = f" ({', '.join(flags)})" if flags else ""
        return f"{tool_name.upper()} {schema}.{table}{suffix}"
    elif tool_name == "execute_transaction":
        statements = args.get("statements")
        mode = "DRY RUN" if args.get("dry_run") is True else "COMMIT"
        if isinstance(statements, list):
            body = ";\n".join(str(s).strip().rstrip(";") for s in statements)
            return f"{mode}: {body}"[:1000]
        return mode
    elif tool_name == "backup_query":
        sql = args.get("sql")
        return f"BACKUP_QUERY: {str(sql).strip()}"[:1000] if sql else "BACKUP_QUERY"
    elif tool_name == "propose_migration":
        return f"PROPOSE_MIGRATION {args.get('name', '?')}"[:1000]
    elif tool_name == "apply_migration":
        return f"APPLY_MIGRATION {args.get('migration_id', '?')}"
    elif tool_name == "restore_backup":
        mode = " (dry run)" if args.get("dry_run") is True else ""
        return f"RESTORE_BACKUP {args.get('name', '?')}{mode}"
    elif tool_name == "list_tables":
        schema = args.get("schema", "all")
        return f"LIST TABLES ({schema})"
    elif tool_name == "list_schemas":
        return "LIST SCHEMAS"
    return tool_name


# Error codes meaning the server refused the call before it reached the database, which
# the audit page shows as "Blocked (Policy)".
_POLICY_CODES = frozenset(
    {
        "dangerous_statement",
        "read_only_violation",
        "schema_not_allowed",
        "feature_disabled",
        "query_too_long",
        "invalid_sql",
    }
)
_TIMEOUT_CODES = frozenset({"query_timeout", "lock_timeout"})


def tool_outcome(result: Any) -> tuple[str, str | None, int | None]:
    """``(status, error_code, rows)`` for a ``tools/call`` result, for the audit log.

    A failed tool call does not raise out of ``call_next``: the SDK has already turned our
    ``ToolError`` into a result with ``isError`` set by the time middleware sees it. This
    used to be recorded as a success with no row count - every refusal and failure in the
    audit log read "success", and ``rows_returned`` was empty on all but one row ever.
    """
    data = _as_wire_dict(result)
    if data.get("isError"):
        code = _error_code(data)
        if code in _POLICY_CODES:
            return "policy_violation", code, None
        if code in _TIMEOUT_CODES:
            return "timeout", code, None
        return "error", code, None
    payload = data.get("structuredContent")
    if isinstance(payload, dict) and set(payload) == {"result"}:
        payload = payload["result"]  # the SDK's wrapper for non-object return values
    return "success", None, _row_count(payload if payload is not None else data)


def audit_details(result: Any) -> dict[str, Any] | None:
    """What a write did beyond its row count: dry run or commit, per statement, backup.

    Taken from the tool's own result, so the audit records what happened rather than
    what was asked. ``None`` for reads, which have nothing to add.
    """
    data = _as_wire_dict(result)
    if data.get("isError"):
        body = _error_body(data)
        if body and "failed_statement" in body:
            return {"failed_statement": body["failed_statement"], "rolled_back": True}
        return None
    payload = data.get("structuredContent")
    if not isinstance(payload, dict):
        return None
    details: dict[str, Any] = {}
    for key in ("dry_run", "committed", "batches", "complete"):
        if key in payload:
            details[key] = payload[key]
    statements = payload.get("statements")
    if isinstance(statements, list):
        details["statements"] = [
            {
                k: s[k]
                for k in ("index", "statement", "target", "affected_rows", "row_count")
                if isinstance(s, dict) and k in s
            }
            for s in statements
        ]
    backup = payload.get("backup")
    if isinstance(backup, dict) and "name" in backup:
        details["backup"] = backup["name"]
        details["backup_rows"] = backup.get("rows")
    if isinstance(payload.get("restored"), list):
        details["backup"] = payload.get("name")
        details["restored"] = [
            {"into": r.get("into"), "rows": r.get("rows")}
            for r in payload["restored"]
            if isinstance(r, dict)
        ]
    migration = payload.get("migration")
    if isinstance(migration, dict) and "id" in migration:
        details["migration"] = {
            k: migration[k] for k in ("id", "name", "status", "sql_sha256") if k in migration
        }
    if isinstance(payload.get("sql_sha256"), str):
        details.setdefault("migration", {})["sql_sha256"] = payload["sql_sha256"]
    exposure = payload.get("api_exposure")
    if isinstance(exposure, list) and exposure:
        details["api_exposure"] = [
            {"relation": e.get("relation"), "action": e.get("action")}
            for e in exposure
            if isinstance(e, dict)
        ]
    return details or None


def _error_body(data: dict[str, Any]) -> dict[str, Any] | None:
    for block in data.get("content") or ():
        text = block.get("text") if isinstance(block, dict) else None
        if isinstance(text, str) and "{" in text:
            try:
                body = json.loads(text[text.index("{") :])
            except ValueError:
                continue
            if isinstance(body, dict):
                return body
    return None


def _as_wire_dict(result: Any) -> dict[str, Any]:
    if isinstance(result, dict):
        return result
    dump = getattr(result, "model_dump", None)
    if callable(dump):
        dumped = dump(by_alias=True, mode="json", exclude_none=True)
        if isinstance(dumped, dict):
            return dumped
    return {}


def _error_code(data: dict[str, Any]) -> str:
    """The stable ``error`` code from our JSON error body, wherever the SDK put it."""
    body = _error_body(data)
    if body is not None and isinstance(body.get("error"), str):
        return str(body["error"])
    return "tool_error"


def _row_count(result: Any) -> int | None:
    """Best-effort row count for the log line, for §19's ``row_count`` field."""
    if isinstance(result, dict):
        for key in ("row_count", "count", "affected_rows"):
            value = result.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
        if "rows" in result and isinstance(result["rows"], list):
            return len(result["rows"])
    elif isinstance(result, list):
        return len(result)
    return None

