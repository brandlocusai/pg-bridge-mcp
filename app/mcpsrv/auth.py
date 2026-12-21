"""Bearer-token authentication for the MCP endpoint (L6).

Supports:
1. Brandlocus Multi-Tenant dynamic developer tokens verified against Neon DB.
2. Static secret fallback (for standalone deployments or admin service tokens).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, Protocol

import asyncpg
from starlette.types import ASGIApp, Receive, Scope, Send

from app.config.logging import get_logger
from app.config.settings import sanitize_schema_list
from app.context import Principal, current_client_ip, current_database, current_principal
from app.db.dsn import is_postgres_dsn
from app.db.manager import MultiTenantDatabaseManager
from app.db.pool import Database
from app.platform.connect import platform_ssl_context
from app.security.crypto import decrypt_dsn

log = get_logger(__name__)

# Kept under its old name; the implementation is shared with app/platform.
_build_ssl_context_for_dsn = platform_ssl_context

_UNAUTHORIZED_BODY = (
    b'{"error":"unauthorized",'
    b'"message":"This MCP endpoint requires an Authorization: Bearer <token> header."}'
)


class VerificationResult:
    """Outcome of a credential check.

    A failed authentication attempt and an unavailable token store are intentionally
    distinct.  Returning 401 for the latter tells MCP clients to discard a perfectly
    valid developer token, and used to hide production database outages as auth bugs.
    """

    __slots__ = (
        "database",
        "ok",
        "principal",
        "reason",
        "secret_index",
        "status_code",
    )

    def __init__(
        self,
        ok: bool,
        *,
        secret_index: int | None = None,
        principal: Principal | None = None,
        database: Database | None = None,
        reason: str = "",
        status_code: int = 401,
    ) -> None:
        self.ok = ok
        self.secret_index = secret_index
        self.principal = principal
        self.database = database
        self.reason = reason
        self.status_code = status_code


class SecretVerifier(Protocol):
    """Checks a presented bearer token."""

    async def verify(self, token: str) -> VerificationResult: ...


class StaticSecretVerifier:
    """Compares against one or more configured secrets in constant time."""

    def __init__(self, secrets: tuple[str, ...]) -> None:
        self._secrets = tuple(s.encode("utf-8") for s in secrets)

    def verify(self, token: str) -> VerificationResult:
        if not self._secrets:
            return VerificationResult(False, reason="no_secret_configured")

        presented = token.encode("utf-8")
        matched: int | None = None
        for index, secret in enumerate(self._secrets):
            if hmac.compare_digest(presented, secret) and matched is None:
                matched = index

        if matched is None:
            return VerificationResult(False, reason="invalid_secret")
        return VerificationResult(True, secret_index=matched)


class _CachedToken:
    def __init__(self, principal: Principal, db: Database, timestamp: float) -> None:
        self.principal = principal
        self.db = db
        self.timestamp = timestamp


class NeonDatabaseTokenVerifier:
    """Dynamic developer token verifier backed by Neon Postgres metadata."""

    def __init__(
        self,
        platform_database_url: str,
        encryption_master_key: str,
        db_manager: MultiTenantDatabaseManager,
        static_verifier: StaticSecretVerifier | None = None,
        cache_ttl_seconds: float = 2.0,
        on_policy_change: Callable[[Principal], Awaitable[None]] | None = None,
    ) -> None:
        self._platform_url = platform_database_url
        self._encryption_key = encryption_master_key
        self._db_manager = db_manager
        self._static_verifier = static_verifier
        self._cache_ttl = cache_ttl_seconds
        # Called when a refresh finds that an administrator changed what a token's
        # connection allows, so connected clients can be told to re-list their tools.
        self._on_policy_change = on_policy_change
        self._cache: dict[str, _CachedToken] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._lock = asyncio.Lock()
        # Misconfigurations already reported, so a bad allow-list is logged once rather
        # than on every cache refresh for as long as it stays unfixed.
        self._reported_schema_settings: set[tuple[str, tuple[str, ...]]] = set()

    async def verify(self, token: str) -> VerificationResult:
        # Check static secret fallback first
        if self._static_verifier:
            static_res = self._static_verifier.verify(token)
            if static_res.ok:
                return static_res

        token_hash = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
        now = time.monotonic()

        # Check in-memory cache
        async with self._lock:
            cached = self._cache.get(token_hash)
            if cached and (now - cached.timestamp < self._cache_ttl):
                return VerificationResult(
                    True,
                    principal=cached.principal,
                    database=cached.db,
                )

        # 1. Connect to Neon platform DB and lookup developer token + connection
        try:
            ssl_ctx = _build_ssl_context_for_dsn(self._platform_url)
            conn = await asyncpg.connect(self._platform_url, timeout=10.0, ssl=ssl_ctx)
        except Exception as exc:
            log.error("neon_platform_connect_failed", error=str(exc), exc_type=type(exc).__name__)
            # The connection failure is an infrastructure issue, not proof that the
            # supplied developer token is invalid.  Keep exception details in the
            # server log, but never expose hostnames or connection errors to callers.
            return VerificationResult(
                False,
                reason="platform_database_unavailable",
                status_code=503,
            )

        try:
            row = await conn.fetchrow(
                """
                SELECT 
                  t.id as token_id, t.user_id, t.connection_id, t.is_revoked, t.expires_at,
                  t.read_only_override, t.allowed_schemas_override,
                  c.slug as connection_slug, c.name as connection_name, c.encrypted_dsn,
                  c.read_only as conn_read_only, c.allowed_schemas as conn_allowed_schemas,
                  c.statement_timeout_ms, c.max_result_rows, c.max_result_bytes,
                  c.is_active as conn_active,
                  -- Read through to_jsonb so a control plane that has not yet added
                  -- these columns yields NULL (no permission) instead of failing every
                  -- token lookup with "column does not exist".
                  (to_jsonb(c) ->> 'allow_ddl')::boolean as conn_allow_ddl,
                  (to_jsonb(c) ->> 'enable_dangerous_tools')::boolean
                    as conn_enable_dangerous_tools,
                  (to_jsonb(c) ->> 'max_statement_timeout_ms')::int
                    as conn_max_statement_timeout_ms,
                  (to_jsonb(c) ->> 'allow_migrations')::boolean as conn_allow_migrations,
                  (to_jsonb(c) ->> 'auto_approve_migrations')::boolean
                    as conn_auto_approve_migrations,
                  CASE WHEN jsonb_typeof(to_jsonb(c) -> 'api_exposed_schemas') = 'array'
                       THEN ARRAY(SELECT jsonb_array_elements_text(
                                to_jsonb(c) -> 'api_exposed_schemas'))
                  END as conn_api_exposed_schemas
                FROM public.developer_tokens t
                JOIN public.database_connections c ON c.id = t.connection_id
                WHERE t.token_hash = $1
                LIMIT 1
                """,
                token_hash,
            )

            if row is None:
                return VerificationResult(False, reason="invalid_token")

            if row["is_revoked"] or not row["conn_active"]:
                return VerificationResult(False, reason="token_or_connection_revoked")

            if row["expires_at"] and row["expires_at"] < datetime.now(UTC):
                return VerificationResult(False, reason="token_expired")

            # Asynchronously touch last_used_at with reference retention
            task = asyncio.create_task(self._update_last_used(row["token_id"]))
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)

        except Exception as exc:
            log.error("token_query_failed", error=str(exc), exc_type=type(exc).__name__)
            return VerificationResult(
                False,
                reason="platform_database_unavailable",
                status_code=503,
            )
        finally:
            await conn.close()

        # 2. Decrypt target connection string
        try:
            decrypted_dsn = decrypt_dsn(row["encrypted_dsn"], self._encryption_key)
        except Exception as exc:
            log.error("dsn_decryption_failed", error=str(exc), exc_type=type(exc).__name__)
            return VerificationResult(
                False,
                reason="connection_configuration_unavailable",
                status_code=503,
            )

        # A stored value that is not a connection URI cannot be fixed by retrying: the
        # control plane wrote something else into the vault (a truncated paste, a
        # browser-autofilled password).  Say so instead of blaming the target database.
        if not is_postgres_dsn(decrypted_dsn):
            log.error(
                "stored_dsn_malformed",
                connection_id=str(row["connection_id"]),
                connection_slug=row["connection_slug"],
            )
            return VerificationResult(
                False,
                reason="connection_configuration_invalid",
                status_code=503,
            )

        # 3. Determine effective policies and provision database pool
        read_only = (
            row["read_only_override"]
            if row["read_only_override"] is not None
            else row["conn_read_only"]
        )
        # Sanitized separately: an override left empty once its setting names are dropped
        # means "inherit", so it must fall back to the connection's list, never straight
        # to public, which the connection may not allow at all.
        override, ignored_override = sanitize_schema_list(row["allowed_schemas_override"] or ())
        inherited, ignored_inherited = sanitize_schema_list(row["conn_allowed_schemas"] or ())
        ignored = ignored_override + ignored_inherited
        if ignored:
            self._report_schema_settings(row, ignored)
        allowed_schemas = override or inherited or ("public",)
        statement_timeout = row["statement_timeout_ms"] or 15000
        max_rows = row["max_result_rows"] or 500

        try:
            db = await self._db_manager.get_or_create(
                str(row["connection_id"]),
                decrypted_dsn,
                read_only=read_only,
                statement_timeout_ms=statement_timeout,
            )
        except Exception as exc:
            log.error("target_pool_failed", error=str(exc), exc_type=type(exc).__name__)
            return VerificationResult(
                False,
                reason="target_database_unavailable",
                status_code=503,
            )

        principal = Principal(
            kind="developer_token",
            token_id=str(row["token_id"]),
            user_id=str(row["user_id"]),
            connection_id=str(row["connection_id"]),
            connection_slug=row["connection_slug"],
            read_only=read_only,
            allowed_schemas=allowed_schemas,
            statement_timeout_ms=statement_timeout,
            max_result_rows=max_rows,
            allow_ddl=bool(row["conn_allow_ddl"]),
            enable_dangerous_tools=bool(row["conn_enable_dangerous_tools"]),
            max_statement_timeout_ms=_row_value(row, "conn_max_statement_timeout_ms"),
            api_exposed_schemas=sanitize_schema_list(
                _row_value(row, "conn_api_exposed_schemas") or ()
            )[0],
            allow_migrations=bool(_row_value(row, "conn_allow_migrations")),
            auto_approve_migrations=bool(_row_value(row, "conn_auto_approve_migrations")),
        )

        async with self._lock:
            previous = self._cache.get(token_hash)
            self._cache[token_hash] = _CachedToken(principal, db, now)

        if (
            previous is not None
            and previous.principal.policy_fingerprint() != principal.policy_fingerprint()
        ):
            log.info(
                "connection_policy_changed",
                connection_id=principal.connection_id,
                read_only=principal.read_only,
                ddl_enabled=principal.ddl_enabled,
            )
            if self._on_policy_change is not None:
                try:
                    await self._on_policy_change(principal)
                except Exception as exc:
                    log.warning("policy_change_notify_failed", error=type(exc).__name__)

        return VerificationResult(True, principal=principal, database=db)

    def _report_schema_settings(self, row: Any, ignored: tuple[str, ...]) -> None:
        """Log setting names found in a connection's schema allow-list, once each.

        They are dropped rather than refused: rejecting the token would take the
        connection down over a typo, while keeping them as one schema name refuses every
        real schema. Neither name grants anything here; the connection's own toggles do.
        """
        key = (str(row["connection_id"]), ignored)
        if key in self._reported_schema_settings:
            return
        self._reported_schema_settings.add(key)
        log.warning(
            "allowed_schemas_contains_settings",
            connection_id=str(row["connection_id"]),
            connection_slug=row["connection_slug"],
            ignored=list(ignored),
            detail=(
                "these are server settings, not schema names, and were ignored. Remove "
                "them from the connection's Allowed Schemas in the dashboard and use the "
                "connection's permission toggles instead."
            ),
        )

    async def _update_last_used(self, token_id: Any) -> None:
        try:
            ssl_ctx = _build_ssl_context_for_dsn(self._platform_url)
            conn = await asyncpg.connect(self._platform_url, timeout=5.0, ssl=ssl_ctx)
            try:
                await conn.execute(
                    "UPDATE public.developer_tokens SET last_used_at = NOW() WHERE id = $1",
                    token_id,
                )
            finally:
                await conn.close()
        except Exception as exc:
            log.debug("last_used_update_failed", error=str(exc))


class BearerAuthMiddleware:
    """Guards the MCP path; leaves health routes alone."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        verifier: Any,
        protected_path: str,
        enabled: bool = True,
    ) -> None:
        self.app = app
        self._verifier = verifier
        self._protected_path = protected_path.rstrip("/") or "/"
        self._enabled = enabled

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self._enabled:
            await self.app(scope, receive, send)
            return

        if not self._is_protected(scope):
            await self.app(scope, receive, send)
            return

        token, failure = _extract_bearer(scope)
        if failure is not None:
            await self._reject(scope, send, reason=failure)
            return

        assert token is not None
        if inspect.iscoroutinefunction(getattr(self._verifier, "verify", None)):
            result = await self._verifier.verify(token)
        else:
            result = self._verifier.verify(token)

        if not result.ok:
            await self._reject(
                scope,
                send,
                reason=result.reason,
                status_code=result.status_code,
            )
            return

        scope["postgres_mcp_principal"] = result.principal or {
            "kind": "static_secret",
            "secret_index": result.secret_index,
        }

        # Bind context variables for this request task
        client_ip = _extract_client_ip(scope)
        tok_p = current_principal.set(result.principal)
        tok_d = current_database.set(result.database)
        tok_ip = current_client_ip.set(client_ip)
        try:
            await self.app(scope, receive, send)
        finally:
            current_principal.reset(tok_p)
            current_database.reset(tok_d)
            current_client_ip.reset(tok_ip)

    def _is_protected(self, scope: Scope) -> bool:
        root_path = scope.get("root_path", "") or ""
        path = scope.get("path", "") or ""
        if root_path and path.startswith(root_path):
            path = path[len(root_path) :] or "/"
        return path == self._protected_path or path.startswith(self._protected_path + "/")

    async def _reject(
        self,
        scope: Scope,
        send: Send,
        *,
        reason: str,
        status_code: int = 401,
    ) -> None:
        log.warning("mcp_auth_failed", reason=reason)
        if status_code == 401:
            body = json.dumps(
                {
                    "error": "unauthorized",
                    "reason": reason,
                    "message": (
                        "This MCP endpoint requires a valid "
                        "Authorization: Bearer <token> header."
                    ),
                }
            ).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"www-authenticate", b'Bearer realm="postgres-mcp"'),
            ]
        else:
            body = json.dumps(
                {
                    "error": "service_unavailable",
                    "reason": reason,
                    "message": (
                        "The MCP service cannot currently verify this request. "
                        "Please retry shortly."
                    ),
                }
            ).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"retry-after", b"5"),
            ]
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": body})


def _extract_bearer(scope: Scope) -> tuple[str | None, str | None]:
    for header, value in scope.get("headers", []):
        if header.lower() == b"authorization":
            try:
                text = value.decode("utf-8")
            except UnicodeDecodeError:
                return None, "malformed_authorization_header"
            parts = text.split(" ", 1)
            if len(parts) != 2 or parts[0].lower() != "bearer":
                return None, "malformed_authorization_header"
            token = parts[1].strip()
            if not token:
                return None, "empty_bearer_token"
            return token, None
    return None, "missing_authorization_header"


def _row_value(row: Any, key: str) -> Any:
    """A column that a record (or a test's dict) may not carry; ``None`` if absent."""
    try:
        return row[key]
    except (KeyError, IndexError):
        return None


def _header_text(value: object) -> str | None:
    if isinstance(value, (bytes, bytearray)):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return None  # a malformed header names no address
    return str(value)


def _extract_client_ip(scope: Scope) -> str | None:
    for header, value in scope.get("headers", []):
        name = header.lower()
        if name == b"x-forwarded-for":
            text = _header_text(value)
            if text is not None:
                return text.split(",")[0].strip()
        if name == b"x-real-ip":
            text = _header_text(value)
            if text is not None:
                return text.strip()
    client = scope.get("client")
    if client and isinstance(client, (list, tuple)) and len(client) > 0:
        return str(client[0])
    return None
