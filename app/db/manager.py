"""Multi-tenant database pool manager for Brandlocus Postgre MCP.

Dynamically manages asyncpg connection pools per target PostgreSQL connection string,
with on-demand provisioning and idle pool eviction.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from app.config.logging import get_logger
from app.db.dsn import dsn_digest
from app.db.pool import Database

if TYPE_CHECKING:
    from app.config.settings import Settings

log = get_logger(__name__)


@dataclass
class _ManagedPoolEntry:
    db: Database
    last_accessed: float
    connection_id: str


class MultiTenantDatabaseManager:
    """Manages active PostgreSQL Database instances across multiple target databases."""

    def __init__(self, settings: Settings, max_idle_seconds: float = 900.0) -> None:
        self._settings = settings
        self._max_idle_seconds = max_idle_seconds
        self._pools: dict[str, _ManagedPoolEntry] = {}
        self._lock = asyncio.Lock()
        self._eviction_task: asyncio.Task[None] | None = None
        self._closing_tasks: set[asyncio.Task[None]] = set()
        self._closing = False

    async def get_or_create(
        self,
        connection_id: str,
        dsn: str,
        *,
        read_only: bool = True,
        statement_timeout_ms: int | None = None,
    ) -> Database:
        """Gets existing Database instance for connection_id or provisions a new one."""
        now = time.monotonic()
        # The DSN is part of the identity, not just the access mode: rotating credentials
        # in the control plane must not leave requests served by a pool still holding the
        # previous ones until idle eviction.
        pool_key = f"{connection_id}:{'ro' if read_only else 'rw'}:{dsn_digest(dsn)}"
        async with self._lock:
            entry = self._pools.get(pool_key)
            if entry is not None:
                entry.last_accessed = now
                return entry.db

            # Any other pool for this connection is now stale - its mode or its DSN has
            # been superseded. Close it rather than leaving it to the eviction loop.
            for stale_key in [
                key
                for key, existing in self._pools.items()
                if existing.connection_id == connection_id and key != pool_key
            ]:
                stale = self._pools.pop(stale_key)
                log.info("replacing_superseded_pool", connection_id=connection_id)
                task = asyncio.create_task(stale.db.close(timeout=5.0))
                self._closing_tasks.add(task)
                task.add_done_callback(self._closing_tasks.discard)

            log.info("provisioning_target_pool", connection_id=connection_id, read_only=read_only)
            db = await Database.create_for_dsn(
                self._settings,
                dsn=dsn,
                read_only=read_only,
                statement_timeout_ms=statement_timeout_ms,
            )
            self._pools[pool_key] = _ManagedPoolEntry(
                db=db,
                last_accessed=now,
                connection_id=connection_id,
            )

            if self._eviction_task is None or self._eviction_task.done():
                self._eviction_task = asyncio.create_task(self._eviction_loop())

            return db

    async def _eviction_loop(self) -> None:
        """Periodically scans and closes pools that have been idle past max_idle_seconds."""
        while not self._closing:
            await asyncio.sleep(60)
            now = time.monotonic()
            to_evict: list[str] = []

            async with self._lock:
                for pool_key, entry in list(self._pools.items()):
                    if now - entry.last_accessed > self._max_idle_seconds:
                        to_evict.append(pool_key)

                for pool_key in to_evict:
                    if pool_key in self._pools:
                        entry = self._pools.pop(pool_key)
                        log.info("evicting_idle_pool", connection_id=entry.connection_id)
                        t = asyncio.create_task(entry.db.close(timeout=5.0))
                        self._closing_tasks.add(t)
                        t.add_done_callback(self._closing_tasks.discard)

    async def close_all(self, shutdown_timeout: float = 10.0) -> None:
        """Closes all managed pools gracefully during server shutdown."""
        self._closing = True
        if self._eviction_task and not self._eviction_task.done():
            self._eviction_task.cancel()

        async with self._lock:
            entries = list(self._pools.values())
            self._pools.clear()

        log.info("closing_all_managed_pools", count=len(entries))
        tasks = [entry.db.close(timeout=shutdown_timeout) for entry in entries]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
