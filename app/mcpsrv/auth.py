"""Bearer-token authentication for the MCP endpoint (L6).

Written as raw ASGI middleware rather than Starlette's ``BaseHTTPMiddleware``, for two
reasons that matter here: ``BaseHTTPMiddleware`` wraps the response in a task group,
which interferes with the long-lived SSE stream that streamable HTTP uses, and it does
not let us reject a request *before* the body is read.

We do not use the SDK's ``TokenVerifier``/``AuthSettings`` path. That path is an OAuth 2.1
resource-server implementation: ``AuthSettings`` requires ``issuer_url`` and
``resource_server_url``, it mounts protected-resource metadata endpoints, and a 401 from
it tells clients to go discover an authorization server. With a shared static secret there
is no authorization server to discover, so clients would chase a dead end. A plain bearer
check is the honest implementation of a shared secret.

:class:`SecretVerifier` is the seam for changing that later — an OAuth or per-tenant
implementation slots in without touching the middleware.
"""

from __future__ import annotations

import hmac
from typing import Protocol

from starlette.types import ASGIApp, Receive, Scope, Send

from app.config.logging import get_logger
from app.observability.redact import fingerprint

log = get_logger(__name__)

_UNAUTHORIZED_BODY = (
    b'{"error":"unauthorized",'
    b'"message":"This MCP endpoint requires an Authorization: Bearer <token> header."}'
)


class VerificationResult:
    """Outcome of a credential check."""

    __slots__ = ("ok", "reason", "secret_index")

    def __init__(self, ok: bool, *, secret_index: int | None = None, reason: str = "") -> None:
        self.ok = ok
        self.secret_index = secret_index
        self.reason = reason


class SecretVerifier(Protocol):
    """Checks a presented bearer token.

    The extension point for OAuth introspection, JWT validation, or per-tenant tokens.
    An implementation returning a ``secret_index`` (or, later, a tenant id) is how the
    request's principal gets established.
    """

    def verify(self, token: str) -> VerificationResult: ...


class StaticSecretVerifier:
    """Compares against one or more configured secrets in constant time.

    Multiple secrets are accepted so a rotation is a two-step deploy — add the new
    secret, move clients over, remove the old one — rather than a synchronised cutover.

    ``hmac.compare_digest`` is used rather than ``==`` so that comparison time does not
    depend on how many leading characters matched. The practical risk over a network is
    low, but the correct primitive costs nothing.
    """

    def __init__(self, secrets: tuple[str, ...]) -> None:
        self._secrets = tuple(s.encode("utf-8") for s in secrets)

    def verify(self, token: str) -> VerificationResult:
        if not self._secrets:
            return VerificationResult(False, reason="no_secret_configured")

        presented = token.encode("utf-8")
        matched: int | None = None
        # Every secret is checked even after a match, so the work done does not reveal
        # which secret matched or how many were tried.
        for index, secret in enumerate(self._secrets):
            if hmac.compare_digest(presented, secret) and matched is None:
                matched = index

        if matched is None:
            return VerificationResult(False, reason="invalid_secret")
        return VerificationResult(True, secret_index=matched)


class BearerAuthMiddleware:
    """Guards the MCP path; leaves every other route alone.

    Scoped to one exact path rather than a prefix match so it cannot accidentally start
    protecting (or stop protecting) a route added later. ``/health`` is deliberately
    outside it: the SDK does not authenticate ``custom_route`` handlers, and a container
    orchestrator cannot present a bearer token anyway.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        verifier: SecretVerifier,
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
        result = self._verifier.verify(token)
        if not result.ok:
            await self._reject(scope, send, reason=result.reason, token=token)
            return

        # Carried in the ASGI scope so a later tenant-aware verifier can hand the
        # principal to request handling without a global.
        scope["postgres_mcp_principal"] = {
            "kind": "static_secret",
            "secret_index": result.secret_index,
        }
        await self.app(scope, receive, send)

    def _is_protected(self, scope: Scope) -> bool:
        """Match the MCP path exactly, after removing any mount prefix.

        ``root_path`` is stripped because a reverse proxy or ASGI mount can prefix the
        path; comparing the raw path would silently stop protecting ``/mcp`` the moment
        the server was mounted under a sub-path.
        """
        root_path = scope.get("root_path", "") or ""
        path = scope.get("path", "") or ""
        if root_path and path.startswith(root_path):
            path = path[len(root_path) :] or "/"
        normalized = path.rstrip("/") or "/"
        return normalized == self._protected_path

    async def _reject(
        self, scope: Scope, send: Send, *, reason: str, token: str | None = None
    ) -> None:
        """Respond 401 without reading the request body.

        Returning before touching ``receive`` means an unauthenticated caller cannot make
        us buffer a large body; the connection is closed with the response.
        """
        client = scope.get("client")
        log.warning(
            "auth_rejected",
            reason=reason,
            client_ip=client[0] if client else None,
            # A short hash, never the token: it correlates repeated attempts from one
            # client in the logs while remaining useless to anyone reading them.
            token_fingerprint=fingerprint(token) if token else None,
        )
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    # Advertises the scheme without a resource-metadata pointer: we are
                    # not an OAuth resource server, so pointing at discovery would send
                    # clients somewhere that does not exist.
                    (b"www-authenticate", b'Bearer realm="postgres-mcp"'),
                    (b"content-length", str(len(_UNAUTHORIZED_BODY)).encode()),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": _UNAUTHORIZED_BODY})


def _extract_bearer(scope: Scope) -> tuple[str | None, str | None]:
    """Pull the bearer token out of the request headers.

    Returns ``(token, None)`` on success or ``(None, reason)`` on failure.
    """
    for name, value in scope.get("headers", []):
        if name.lower() != b"authorization":
            continue
        try:
            header = value.decode("latin-1").strip()
        except UnicodeDecodeError:
            return None, "undecodable_header"

        scheme, _, credentials = header.partition(" ")
        if scheme.lower() != "bearer":
            return None, "wrong_scheme"
        credentials = credentials.strip()
        if not credentials:
            return None, "empty_token"
        return credentials, None

    return None, "missing_header"
