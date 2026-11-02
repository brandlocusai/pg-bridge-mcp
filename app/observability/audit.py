"""Platform audit and telemetry logging for Brandlocus MCP (L6).

Captures every tool invocation across all tenant databases, recording developer
identity, target database, tool name, SQL query fingerprint, execution duration,
row count, error codes, and client IP into the central Neon audit storage.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

import asyncpg

from app.config.logging import get_logger

log = get_logger(__name__)


@dataclass(frozen=True)
class AuditEvent:
    token_id: str | None
    user_id: str | None
    connection_id: str | None
    tool_name: str
    sql_fingerprint: str | None
    status: str
    duration_ms: int
    rows_returned: int | None
    error_code: str | None
    client_ip: str | None
    details: dict[str, Any] | None = None
    """For write tools: dry run or commit, per-statement counts, backup name."""


class PlatformAuditLogger:
    """Asynchronous, non-blocking audit logger writing to Neon mcp_audit_logs."""

    def __init__(self, platform_database_url: str, queue_size: int = 5000) -> None:
        self._url = platform_database_url
        self._queue: asyncio.Queue[AuditEvent] = asyncio.Queue(maxsize=queue_size)
        self._pool: asyncpg.Pool | None = None
        self._worker_task: asyncio.Task[None] | None = None
        self._closing = False
        # Cleared the first time an insert finds no `details` column, i.e. a control
        # plane that has not run its migration yet; events are then stored without it.
        self._details_column = True

    async def start(self) -> None:
        """Start the background audit worker and connection pool."""
        if not self._url:
            return
        try:
            self._pool = await asyncpg.create_pool(
                dsn=self._url,
                min_size=1,
                max_size=3,
                timeout=10.0,
                command_timeout=15.0,
            )
            self._worker_task = asyncio.create_task(self._worker())
            log.info("audit_logger_started")
        except Exception as exc:
            log.warning("audit_logger_pool_failed", error=str(exc))
            # Still start worker so it can attempt on-demand connect if pool failed
            self._worker_task = asyncio.create_task(self._worker())

    def record(
        self,
        *,
        token_id: str | None,
        user_id: str | None,
        connection_id: str | None,
        tool_name: str,
        sql_fingerprint: str | None,
        status: str,
        duration_ms: int,
        rows_returned: int | None = None,
        error_code: str | None = None,
        client_ip: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Enqueue an audit event without blocking the caller."""
        if self._closing:
            return
        event = AuditEvent(
            details=details,
            token_id=token_id,
            user_id=user_id,
            connection_id=connection_id,
            tool_name=tool_name,
            sql_fingerprint=sql_fingerprint,
            status=status,
            duration_ms=duration_ms,
            rows_returned=rows_returned,
            error_code=error_code,
            client_ip=client_ip,
        )
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            log.warning("audit_log_queue_full", dropped_tool=tool_name)

    async def _worker(self) -> None:
        """Continuously drain audit events and persist them in Neon."""
        while not self._closing:
            try:
                event = await self._queue.get()
                await self._persist_event(event)
                self._queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.debug("audit_worker_loop_error", error=str(exc))
                await asyncio.sleep(0.5)

    async def _persist_event(self, event: AuditEvent) -> None:
        """Insert a single audit record into Neon."""
        t_id = uuid.UUID(event.token_id) if event.token_id else None
        u_id = uuid.UUID(event.user_id) if event.user_id else None
        c_id = uuid.UUID(event.connection_id) if event.connection_id else None

        columns = (
            "token_id, user_id, connection_id, tool_name, sql_fingerprint, "
            "status, duration_ms, rows_returned, error_code, client_ip"
        )
        params: tuple[Any, ...] = (
            t_id,
            u_id,
            c_id,
            event.tool_name,
            event.sql_fingerprint,
            event.status,
            event.duration_ms,
            event.rows_returned,
            event.error_code,
            event.client_ip,
        )
        placeholders = [f"${i}" for i in range(1, len(params) + 1)]
        if self._details_column:
            columns += ", details"
            params = (*params, json.dumps(event.details, default=str) if event.details else None)
            placeholders.append(f"${len(params)}::jsonb")
        # Column names and placeholders are fixed text; every value is bound.
        sql = (
            f"INSERT INTO public.mcp_audit_logs ({columns}) "  # noqa: S608
            f"VALUES ({', '.join(placeholders)})"
        )

        try:
            await self._insert(sql, params)
        except asyncpg.UndefinedColumnError:
            # The control plane has not added mcp_audit_logs.details yet. Keep auditing
            # without it rather than losing the event.
            log.warning("audit_details_column_missing", detail="run the control plane migration")
            self._details_column = False
            await self._persist_event(event)
        except Exception as exc:
            log.warning("audit_persist_failed", tool=event.tool_name, error=str(exc))

    async def _insert(self, sql: str, params: tuple[Any, ...]) -> None:
        if self._pool is not None:
            async with self._pool.acquire() as conn:
                await conn.execute(sql, *params)
            return
        conn = await asyncpg.connect(self._url, timeout=5.0)
        try:
            await conn.execute(sql, *params)
        finally:
            await conn.close()

    async def close(self, timeout: float = 3.0) -> None:
        """Drain remaining logs and gracefully terminate."""
        self._closing = True
        if self._worker_task is not None:
            # Drain up to timeout seconds
            drain_deadline = time.monotonic() + timeout
            while not self._queue.empty() and time.monotonic() < drain_deadline:
                with contextlib.suppress(Exception):
                    event = self._queue.get_nowait()
                    await self._persist_event(event)
                    self._queue.task_done()

            self._worker_task.cancel()
            with contextlib.suppress(Exception):
                await self._worker_task

        if self._pool is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._pool.close(), timeout=timeout)
