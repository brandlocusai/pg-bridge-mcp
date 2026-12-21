"""asyncpg connection pooling and the read-only guard (L3).

Raises raw asyncpg exceptions rather than domain ones. Translation happens once, at the
MCP boundary (``app/mcpsrv/errors.py``), which keeps this module free of any dependency
on the error mapper and therefore free of an import cycle.

Three things here are load-bearing for correctness and are easy to get subtly wrong:

**Read-only is a startup parameter, not a per-transaction SET.** ``SET TRANSACTION READ
ONLY`` must be the first statement in its transaction or PostgreSQL raises 25001, which
makes correctness depend on statement ordering forever. ``default_transaction_read_only``
in ``server_settings`` applies to every transaction on the connection regardless of
order.

**Separate read and write pools.** When writes are enabled, the read pool still carries
``default_transaction_read_only=on``, so the SELECT path is structurally incapable of
writing even if the SQL policy layer were bypassed entirely. It also means a runaway
analytics query cannot starve the CRUD path of connections.

**The guard is verified, not assumed.** PgBouncer in transaction pooling mode silently
drops startup parameters that are not listed in ``track_extra_parameters``, and
``default_transaction_read_only`` is exactly such a parameter. Without a check, a
deployment behind a pooler would lose this control with no error anywhere. So we prove it
twice: once at startup by attempting a write and requiring SQLSTATE 25006, and once per
read transaction by asserting ``transaction_read_only`` is actually ``on``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import ssl
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Literal

import asyncpg

from app.config.logging import get_logger
from app.config.settings import Settings
from app.exceptions import (
    DatabaseUnavailableError,
    ReadOnlyAssertionFailedError,
    ReadOnlyViolationError,
)

log = get_logger(__name__)

# SQLSTATE 25006: read_only_sql_transaction. PostgreSQL raises this when a write is
# attempted in a read-only transaction, which is exactly what the self-test wants.
SQLSTATE_READ_ONLY = "25006"
# SQLSTATE 42501: insufficient_privilege, raised instead when a least-privilege role
# lacks the grant. Also a pass for the self-test - the write was still refused.
SQLSTATE_INSUFFICIENT_PRIVILEGE = "42501"

PoolRole = Literal["read", "write"]

_RETRY_DELAYS = (0.5, 1.0, 2.0, 5.0, 10.0)
# Retrying continues every 10 s, but an unchanged failure is logged at most this often.
_REPEAT_LOG_SECONDS = 300.0


@dataclass(frozen=True)
class PoolStats:
    size: int
    idle: int
    max_size: int
    min_size: int

    def to_dict(self) -> dict[str, int]:
        return {
            "size": self.size,
            "idle": self.idle,
            "in_use": self.size - self.idle,
            "max_size": self.max_size,
            "min_size": self.min_size,
        }


class Database:
    """Owns the connection pools for the process lifetime.

    Constructed once in the MCP server's lifespan and closed there. Never create a pool
    per request: connection setup involves a TLS handshake and several round trips, which
    would dominate the cost of a fast catalog query.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        dsn: str | None = None,
        read_only: bool | None = None,
        statement_timeout_ms: int | None = None,
    ) -> None:
        self._settings = settings
        self._custom_dsn = dsn
        self._custom_read_only = read_only
        self._custom_statement_timeout_ms = statement_timeout_ms
        self._read_pool: asyncpg.Pool | None = None
        self._write_pool: asyncpg.Pool | None = None
        self._read_only_verified = False
        self._connect_error: str | None = None
        self._connect_task: asyncio.Task[None] | None = None
        self._closing = False
        # Slow-changing facts about the target database (API roles, exposed schemas),
        # cached per pool with a timestamp. See app/db/exposure.py.
        self.facts: dict[str, tuple[float, object]] = {}

    # --- lifecycle --------------------------------------------------------------------

    @classmethod
    async def create_for_dsn(
        cls,
        settings: Settings,
        dsn: str,
        *,
        read_only: bool = True,
        statement_timeout_ms: int | None = None,
    ) -> Database:
        """Build a Database pool instance for a dynamic DSN."""
        db = cls(
            settings,
            dsn=dsn,
            read_only=read_only,
            statement_timeout_ms=statement_timeout_ms,
        )
        await db._open()
        return db

    @classmethod
    async def create(cls, settings: Settings) -> Database:
        """Build the pools without blocking startup on database availability.

        One attempt is made synchronously so a healthy deployment is ready immediately
        and a misconfigured DSN shows up in the logs at once. If it fails we return
        anyway and keep retrying in the background: the database is external, and a
        server that refuses to start when it is briefly unreachable can only be recovered
        by a redeploy, which turns a database blip into an outage.
        """
        db = cls(settings)
        try:
            await db._open()
        except Exception as exc:
            db._connect_error = _describe_connect_error(exc)
            error = _connect_error_text(exc)
            log.warning(
                "database_connect_failed_will_retry",
                reason=db._connect_error,
                error=error,
                detail="server is starting anyway; /health/ready will report not-ready",
            )
            db._connect_task = asyncio.create_task(db._retry_forever(logged=error))
        return db

    async def _open(self) -> None:
        """Open the pools and verify them, publishing only on full success.

        Built into locals and assigned to ``self`` at the very end. With ``min_size=0``,
        ``create_pool()`` returns without opening a socket, so a pool for an unreachable
        host is created happily and only the verification step fails. Assigning as we go
        would therefore leave ``connected`` reporting True for a database that cannot be
        reached, and hand callers a pool that fails on every acquire.
        """
        settings = self._settings
        is_read_only = (
            self._custom_read_only
            if self._custom_read_only is not None
            else settings.read_only
        )
        read_pool: asyncpg.Pool | None = None
        write_pool: asyncpg.Pool | None = None

        try:
            read_pool = await self._create_pool("read")
            # With writes enabled the write pool is separate and *without* the read-only
            # startup parameter, so the two paths cannot be confused for one another.
            if not is_read_only:
                write_pool = await self._create_pool("write")

            verified = await self._verify_read_only_guard(read_pool)
        except BaseException:
            # Do not leak the half-built pools; a retry will construct new ones.
            for pool in (read_pool, write_pool):
                if pool is not None:
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(pool.close(), timeout=2)
            raise

        self._read_pool = read_pool
        self._write_pool = write_pool
        self._read_only_verified = verified
        self._connect_error = None
        log.info(
            "database_ready",
            read_only=is_read_only,
            pools=("read", "write") if write_pool else ("read",),
            read_only_guard_verified=verified,
        )

    async def _create_pool(self, role: PoolRole) -> asyncpg.Pool:
        settings = self._settings
        effective_dsn = self._custom_dsn or settings.database_url.get_secret_value()
        pool = await asyncpg.create_pool(
            dsn=effective_dsn,
            min_size=settings.database_pool_min_size,
            max_size=settings.database_pool_max_size,
            # A connection is recycled after this many queries, which bounds the damage
            # from any per-connection state we failed to reset.
            max_queries=50_000,
            max_inactive_connection_lifetime=300.0,
            # Behind PgBouncer in transaction mode a logical connection maps to different
            # server backends over time, so asyncpg's per-connection prepared-statement
            # cache produces intermittent 'prepared statement ... does not exist'.
            statement_cache_size=0
            if settings.pgbouncer_transaction_mode
            else settings.database_statement_cache_size,
            server_settings=self._server_settings(role),
            ssl=self._ssl_context(),
            init=_init_connection,
            timeout=settings.database_acquire_timeout_seconds,
            command_timeout=settings.client_query_timeout,
        )
        if pool is None:  # pragma: no cover - asyncpg only returns None on misuse
            raise DatabaseUnavailableError("could not create the connection pool")
        return pool

    def _server_settings(self, role: PoolRole) -> dict[str, str]:
        """Session parameters applied to every connection at connect time.

        These are the resource guards. Read-only mode stops writes, but it does nothing
        about a cartesian join or ``generate_series(1, 1e12)`` — a read-only query can
        still saturate CPU and fill the temp tablespace on someone's production database.

        Behind a transaction-mode pooler these startup values do not survive: PgBouncer
        only re-applies parameters the server reports back, and these are not reported,
        so they are re-applied per transaction too (see ``_enter_transaction``).
        """
        settings = self._settings
        values = {
            "application_name": "postgres-mcp",
            **self._transaction_guards(),
            "temp_file_limit": str(settings.temp_file_limit_kb),
            # Deterministic timestamptz rendering; otherwise output depends on the
            # server's local timezone and results differ between deployments.
            "TimeZone": "UTC",
        }
        if role == "read" and not settings.pgbouncer_transaction_mode:
            values["default_transaction_read_only"] = "on"
        return values

    def _transaction_guards(self) -> dict[str, str]:
        """The guards any role may set, so they can also be applied per transaction.

        ``temp_file_limit`` is deliberately not here: only a superuser (or a role granted
        ``SET`` on it) may change it, so it is left to the connection's startup.
        """
        settings = self._settings
        statement_timeout = self._custom_statement_timeout_ms or settings.statement_timeout_ms
        return {
            "statement_timeout": str(statement_timeout),
            "lock_timeout": str(settings.lock_timeout_ms),
            "idle_in_transaction_session_timeout": str(settings.idle_in_transaction_timeout_ms),
            "work_mem": f"{settings.work_mem_kb}kB",
        }

    def _ssl_context(self) -> ssl.SSLContext | bool | str | None:
        """Build the TLS configuration.

        ``sslmode=require`` in a DSN encrypts but verifies *nothing* — it accepts any
        certificate, so it does not protect against an active attacker. For an external
        database reached over an untrusted network, ``verify-full`` with a pinned CA is
        the setting that actually means something, so it is offered explicitly here
        rather than left to a DSN parameter.
        """
        settings = self._settings
        mode = settings.database_ssl_mode

        if mode == "disable":
            return False
        if mode in ("allow", "prefer"):
            effective_dsn = self._custom_dsn or settings.database_url.get_secret_value()
            if "neon.tech" in effective_dsn or "sslmode=require" in effective_dsn:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                return context
            return None  # let asyncpg/libpq negotiate opportunistically
        if mode == "require":
            # Encrypt, but do not verify: asyncpg needs a context with checks disabled.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context

        context = ssl.create_default_context(cafile=settings.database_ssl_root_cert or None)
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = mode == "verify-full"
        return context

    async def _verify_read_only_guard(self, read_pool: asyncpg.Pool) -> bool:
        """Prove the read-only guard is in force on the read pool.

        This is the check that catches a connection pooler dropping
        ``default_transaction_read_only``. If a write *succeeds* on the read pool we
        raise, so the pools are never published and ``/health/ready`` stays red — at that
        point the server's central security claim is false and it should not serve
        traffic.

        Takes the pool as an argument rather than reading ``self._read_pool``, because it
        runs before the pool is published (see ``_open``).

        Returns:
            Whether the guard was verified.
        """
        if self._settings.pgbouncer_transaction_mode:
            # Enforcement moves into each transaction via `transaction(readonly=True)`,
            # which travels with the transaction rather than the session, so the
            # session-level self-test does not apply. Still probe connectivity here:
            # with min_size=0 no connection is opened until something asks for one, so
            # this is the first point at which a bad DSN or unreachable host surfaces.
            async with read_pool.acquire() as conn:
                await conn.fetchval("SELECT 1")
            log.info(
                "read_only_guard_mode",
                mode="per_transaction",
                reason="pgbouncer_transaction_mode",
            )
            return True
        try:
            async with read_pool.acquire() as conn, conn.transaction():
                try:
                    await conn.execute("CREATE TEMP TABLE _postgres_mcp_guard_probe (x int)")
                finally:
                    with contextlib.suppress(Exception):
                        await conn.execute("DROP TABLE IF EXISTS _postgres_mcp_guard_probe")
        except asyncpg.PostgresError as exc:
            sqlstate = getattr(exc, "sqlstate", None)
            if sqlstate in (SQLSTATE_READ_ONLY, SQLSTATE_INSUFFICIENT_PRIVILEGE):
                log.info("read_only_guard_verified", sqlstate=sqlstate)
                return True
            raise
        else:
            log.error(
                "read_only_guard_not_effective",
                detail=(
                    "a write succeeded on the read pool, so default_transaction_read_only "
                    "is not in effect. A connection pooler in transaction mode may be "
                    "dropping it; set PGBOUNCER_TRANSACTION_MODE=true, or add "
                    "default_transaction_read_only to PgBouncer's track_extra_parameters."
                ),
            )
            raise ReadOnlyAssertionFailedError(
                "the database did not enforce read-only mode on the read pool"
            )

    def _stopping(self) -> bool:
        """Whether shutdown has begun.

        Read through a method rather than touching ``self._closing`` directly, so a type
        checker cannot narrow the flag to a constant across an ``await``. It genuinely
        changes while `_retry_forever` is suspended in its sleep, which is the whole
        point of re-checking it there.
        """
        return self._closing

    async def _retry_forever(self, *, logged: str | None = None) -> None:
        """Reconnect in the background until it works, or the server shuts down.

        `while True` with explicit checks rather than `while not self._closing`: the flag
        is set by `close()` while this task is suspended in the sleep, so a loop
        condition would let a type checker narrow it to False and treat the post-await
        re-check as dead code. The re-check is the important one — it is what stops this
        task reopening a pool during shutdown.

        A failure is logged when its error differs from the last one logged (``logged``
        is the one the caller already reported), otherwise at most every
        ``_REPEAT_LOG_SECONDS``: a database that stays down for a day should not write
        8,640 identical warnings.
        """
        delay_index = 0
        failures = 0
        logged_at = time.monotonic()
        while True:
            if self._stopping():
                return
            delay = _RETRY_DELAYS[min(delay_index, len(_RETRY_DELAYS) - 1)]
            await asyncio.sleep(delay)
            if self._stopping():
                return
            try:
                await self._open()
                return
            except Exception as exc:
                self._connect_error = _describe_connect_error(exc)
                delay_index += 1
                failures += 1
                error = _connect_error_text(exc)
                now = time.monotonic()
                if error != logged or now - logged_at >= _REPEAT_LOG_SECONDS:
                    log.warning(
                        "database_reconnect_failed",
                        reason=self._connect_error,
                        error=error,
                        failed_attempts=failures,
                        next_repeat_log_after_seconds=int(_REPEAT_LOG_SECONDS),
                    )
                    logged, logged_at = error, now

    async def close(self, timeout: float = 10.0) -> None:  # noqa: ASYNC109
        """Close the pools, bounded by ``timeout``.

        Bounded because an unreachable database makes ``pool.close()`` wait for in-flight
        queries that will never finish, and a container that ignores SIGTERM gets SIGKILL
        from Docker instead of shutting down cleanly.
        """
        self._closing = True

        if self._connect_task is not None:
            self._connect_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._connect_task

        for name, pool in (("read", self._read_pool), ("write", self._write_pool)):
            if pool is None:
                continue
            try:
                await asyncio.wait_for(pool.close(), timeout=timeout)
                log.info("pool_closed", pool=name)
            except TimeoutError:
                pool.terminate()
                log.warning("pool_close_timed_out_terminated", pool=name, timeout=timeout)
            except Exception as exc:
                log.warning("pool_close_error", pool=name, error=type(exc).__name__)

        self._read_pool = None
        self._write_pool = None

    # --- state ------------------------------------------------------------------------

    @property
    def connected(self) -> bool:
        return self._read_pool is not None

    @property
    def read_only_verified(self) -> bool:
        return self._read_only_verified

    @property
    def connect_error(self) -> str | None:
        return self._connect_error

    @property
    def client_timeout(self) -> float:
        """asyncpg's default per-call timeout; see ``client_timeout_for`` to extend it."""
        return self._settings.client_query_timeout

    def stats(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for name, pool in (("read", self._read_pool), ("write", self._write_pool)):
            if pool is None:
                continue
            out[name] = PoolStats(
                size=pool.get_size(),
                idle=pool.get_idle_size(),
                max_size=pool.get_max_size(),
                min_size=pool.get_min_size(),
            ).to_dict()
        return out

    def pool_modes(self) -> dict[str, dict[str, object]]:
        """Whether each pool can write, and how read-only is enforced on the read pool.

        Reported per pool because a single session-level value is always that of the
        read pool, which is where catalog queries run: database_info used to show
        ``transaction_read_only: "on"`` next to ``read_only: false``.
        """
        modes: dict[str, dict[str, object]] = {}
        if self._read_pool is not None:
            modes["read"] = {
                "read_only": True,
                "enforced_by": (
                    "per_transaction"
                    if self._settings.pgbouncer_transaction_mode
                    else "session_default_and_per_transaction"
                ),
                "guard_verified": self._read_only_verified,
            }
        if self._write_pool is not None:
            modes["write"] = {"read_only": False}
        return modes

    # --- access -----------------------------------------------------------------------

    def _pool(self, *, write: bool) -> asyncpg.Pool:
        pool = self._write_pool if write else self._read_pool
        if pool is None:
            if write and self._read_pool is not None:
                # A deterministic refusal, not an outage: reporting it as a connection
                # failure would mark it retryable.
                raise ReadOnlyViolationError(
                    "this database connection is read-only, so no write connection exists"
                )
            raise DatabaseUnavailableError(
                self._connect_error or "the database is not currently reachable"
            )
        return pool

    @contextlib.asynccontextmanager
    async def read_transaction(self) -> AsyncIterator[asyncpg.Connection]:
        """A verified read-only transaction.

        A transaction is required (not merely convenient) because server-side cursors
        only exist within one. ``readonly=True`` is passed as well as the session default
        so the guard travels with the transaction — that is what keeps this correct behind
        a pooler that drops session parameters.
        """
        pool = self._pool(write=False)
        async with pool.acquire() as conn, conn.transaction(readonly=True):
            await self._enter_transaction(conn, read_only=True)
            yield conn

    @contextlib.asynccontextmanager
    async def write_transaction(
        self,
        *,
        statement_timeout_ms: int | None = None,
        isolation: str | None = None,
        rollback: bool = False,
    ) -> AsyncIterator[asyncpg.Connection]:
        """A read-write transaction on the write pool, atomic per tool call.

        Transactions never span MCP requests: a client that disconnects mid-call would
        otherwise leave a connection pinned in ``idle in transaction`` forever, holding
        locks and blocking VACUUM.

        Args:
            statement_timeout_ms: Overrides the session timeout for this transaction
                only. The caller has already checked it against the administrator's
                maximum (``ToolDeps.write_timeout_ms``).
            isolation: An asyncpg isolation level, e.g. ``"repeatable_read"``.
            rollback: Roll back instead of committing when the block completes: a dry
                run. Everything inside really executed, so the counts are real.
        """
        pool = self._pool(write=True)
        async with pool.acquire() as conn:
            transaction = conn.transaction(isolation=isolation) if isolation else conn.transaction()
            await transaction.start()
            try:
                await self._enter_transaction(
                    conn, read_only=False, statement_timeout_ms=statement_timeout_ms
                )
                yield conn
            except BaseException:
                with contextlib.suppress(Exception):
                    await transaction.rollback()
                raise
            if rollback:
                await transaction.rollback()
            else:
                await transaction.commit()

    async def _enter_transaction(
        self,
        conn: asyncpg.Connection,
        *,
        read_only: bool,
        statement_timeout_ms: int | None = None,
    ) -> None:
        """Make the transaction's guards hold, in at most one round trip.

        On a direct connection the resource guards are already session settings, so only
        a read transaction needs a check. Behind a transaction-mode pooler they are not:
        the session the startup parameters went to is not the backend this transaction
        runs on. So there they are set with ``set_config(..., is_local => true)``, which
        lasts exactly as long as this transaction, on whichever backend that is. The
        read-only check rides along in the same statement.
        """
        if not self._settings.pgbouncer_transaction_mode:
            if statement_timeout_ms is not None:
                await conn.fetchval(
                    "SELECT pg_catalog.set_config('statement_timeout', $1, true)",
                    str(statement_timeout_ms),
                )
            if read_only:
                await self._assert_read_only(conn)
            return

        guards = self._transaction_guards()
        if statement_timeout_ms is not None:
            guards["statement_timeout"] = str(statement_timeout_ms)
        selects = [
            f"pg_catalog.set_config('{name}', ${index}, true)"
            for index, name in enumerate(guards, start=1)
        ]
        selects.append("pg_catalog.current_setting('transaction_read_only', true)")
        # Only setting names from _transaction_guards are interpolated; values are bound.
        row = await conn.fetchrow(f"SELECT {', '.join(selects)}", *guards.values())
        if read_only:
            self._check_read_only(row[-1] if row is not None else None)

    async def _assert_read_only(self, conn: asyncpg.Connection) -> None:
        """Confirm this transaction really is read-only before running anything in it.

        Cheap (one round trip on an already-open connection) and it converts a silently
        missing security control into a loud failure. Runs once per transaction, not once
        per query.
        """
        value = await conn.fetchval("SELECT current_setting('transaction_read_only', true)")
        self._check_read_only(value)

    @staticmethod
    def _check_read_only(value: object) -> None:
        if value != "on":
            log.error("read_only_assertion_failed", observed=value)
            raise ReadOnlyAssertionFailedError(
                "this connection is not in a read-only transaction, so the server's "
                "read-only guarantee cannot be honoured. Refusing to run the query."
            )

    async def healthcheck(self, timeout: float = 1.0) -> None:  # noqa: ASYNC109
        """Verify the database answers. Raises on failure; returns ``None`` on success."""
        pool = self._pool(write=False)
        async with asyncio.timeout(timeout):
            async with pool.acquire() as conn:
                await conn.fetchval("SELECT 1")


async def _init_connection(conn: asyncpg.Connection) -> None:
    """Per-connection setup, run once when a connection joins the pool.

    JSON and JSONB are decoded here so tools receive real Python objects instead of
    strings. Without this, a ``jsonb`` column arrives as text and gets serialized as an
    opaque escaped string, which an agent cannot read through.
    """
    for type_name in ("json", "jsonb"):
        await conn.set_type_codec(
            type_name,
            encoder=json.dumps,
            decoder=json.loads,
            schema="pg_catalog",
        )


def _connect_error_text(exc: BaseException) -> str:
    """The failure as the database or the OS stated it, for the private log only.

    PostgreSQL's own message is what names the cause of a refused login - for SQLSTATE
    28000, ``no pg_hba.conf entry for host ...`` or ``role ... does not exist`` - which a
    SQLSTATE alone cannot. It may name a host, user or database, so it never reaches
    ``/health/ready`` (see ``_describe_connect_error``); the log redactor still scrubs
    secrets and DSNs from it.
    """
    text = f"{type(exc).__name__}: {exc}".strip()
    return text if len(text) <= 500 else text[:500] + "..."


def _describe_connect_error(exc: BaseException) -> str:
    """Summarize a connection failure without leaking credentials.

    asyncpg's messages can embed the DSN. The log redactor would scrub it, but
    ``/health/ready`` is an unauthenticated endpoint, so its body must never carry
    host, user, or password in the first place.
    """
    if isinstance(exc, asyncpg.InvalidPasswordError):
        return "authentication failed"
    if isinstance(exc, asyncpg.InvalidCatalogNameError):
        return "database does not exist"
    if isinstance(exc, asyncpg.InsufficientPrivilegeError):
        return "the configured role lacks the required privileges"
    if isinstance(exc, ReadOnlyAssertionFailedError):
        return "read-only guard could not be verified"
    if isinstance(exc, (OSError, asyncio.TimeoutError, TimeoutError)):
        return "the database host is unreachable"
    if isinstance(exc, asyncpg.PostgresError):
        return f"database error (SQLSTATE {getattr(exc, 'sqlstate', 'unknown')})"
    return type(exc).__name__
