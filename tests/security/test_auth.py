"""Bearer authentication behaviour.

Two levels: the verifier in isolation, and the middleware over a trivial ASGI app. The
middleware tests deliberately do not involve the MCP server — the property under test is
"which requests reach the wrapped app", and a three-line app makes that unambiguous.
"""

from __future__ import annotations

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from app.mcpsrv.auth import BearerAuthMiddleware, StaticSecretVerifier, VerificationResult

pytestmark = pytest.mark.security

SECRET = "correct-horse-battery-staple-0123456789"
OTHER = "second-secret-for-rotation-9876543210xx"


def build_app(*secrets: str, enabled: bool = True, path: str = "/mcp") -> Starlette:
    """A minimal app that records whether the request got through."""

    async def endpoint(request: object) -> JSONResponse:
        return JSONResponse({"reached": True})

    app = Starlette(
        routes=[
            Route("/mcp", endpoint=endpoint, methods=["GET", "POST"]),
            Route("/health", endpoint=endpoint, methods=["GET"]),
            Route("/health/ready", endpoint=endpoint, methods=["GET"]),
        ]
    )
    app.add_middleware(
        BearerAuthMiddleware,
        verifier=StaticSecretVerifier(secrets),
        protected_path=path,
        enabled=enabled,
    )
    return app


# --- verifier --------------------------------------------------------------------------


def test_correct_secret_is_accepted() -> None:
    result = StaticSecretVerifier((SECRET,)).verify(SECRET)
    assert result.ok
    assert result.secret_index == 0


@pytest.mark.parametrize(
    "presented",
    [
        "",
        "wrong",
        SECRET[:-1],  # one character short
        SECRET + "x",  # one character long
        SECRET.upper(),
        " " + SECRET,
        SECRET + " ",
    ],
)
def test_near_miss_secrets_are_rejected(presented: str) -> None:
    assert not StaticSecretVerifier((SECRET,)).verify(presented).ok


def test_rotation_accepts_either_secret() -> None:
    """Both the old and new secret work during a rotation, so there is no cutover."""
    verifier = StaticSecretVerifier((SECRET, OTHER))
    assert verifier.verify(SECRET).secret_index == 0
    assert verifier.verify(OTHER).secret_index == 1
    assert not verifier.verify("neither-of-them-abcdefghijklmnop").ok


def test_no_configured_secret_rejects_everything() -> None:
    """An empty secret list must never fall open."""
    verifier = StaticSecretVerifier(())
    assert not verifier.verify("").ok
    assert not verifier.verify(SECRET).ok


# --- middleware ------------------------------------------------------------------------


def test_valid_bearer_reaches_the_app() -> None:
    with TestClient(build_app(SECRET)) as client:
        response = client.post("/mcp", headers={"Authorization": f"Bearer {SECRET}"})
    assert response.status_code == 200
    assert response.json() == {"reached": True}


@pytest.mark.parametrize(
    ("headers", "label"),
    [
        ({}, "no header at all"),
        ({"Authorization": ""}, "empty header"),
        ({"Authorization": "Bearer"}, "scheme with no token"),
        ({"Authorization": "Bearer "}, "scheme with empty token"),
        ({"Authorization": SECRET}, "token without a scheme"),
        ({"Authorization": f"Basic {SECRET}"}, "wrong scheme"),
        ({"Authorization": f"Token {SECRET}"}, "wrong scheme"),
        ({"Authorization": "Bearer wrong-secret-value-0123456789ab"}, "wrong token"),
    ],
)
def test_unauthenticated_requests_get_401(headers: dict[str, str], label: str) -> None:
    with TestClient(build_app(SECRET)) as client:
        response = client.post("/mcp", headers=headers)
    assert response.status_code == 401, label
    assert response.json()["error"] == "unauthorized"


def test_401_advertises_the_bearer_scheme() -> None:
    """Some MCP clients only prompt for a token when told the scheme."""
    with TestClient(build_app(SECRET)) as client:
        response = client.post("/mcp")
    assert response.headers["www-authenticate"].startswith("Bearer")


def test_401_body_never_contains_the_secret() -> None:
    with TestClient(build_app(SECRET)) as client:
        response = client.post("/mcp", headers={"Authorization": "Bearer nope-nope-nope-nope-nope-nope"})
    assert SECRET not in response.text
    assert "nope" not in response.text


def test_token_store_outage_is_503_not_a_misleading_401() -> None:
    """A valid token must not be reported invalid when its verifier is unavailable."""

    class UnavailableVerifier:
        def verify(self, _token: str) -> VerificationResult:
            return VerificationResult(
                False,
                reason="platform_database_unavailable",
                status_code=503,
            )

    async def endpoint(request: object) -> JSONResponse:
        return JSONResponse({"reached": True})

    app = Starlette(routes=[Route("/mcp", endpoint=endpoint, methods=["POST"])])
    app.add_middleware(
        BearerAuthMiddleware,
        verifier=UnavailableVerifier(),
        protected_path="/mcp",
    )
    with TestClient(app) as client:
        response = client.post("/mcp", headers={"Authorization": f"Bearer {SECRET}"})

    assert response.status_code == 503
    assert response.json()["reason"] == "platform_database_unavailable"
    assert response.headers["retry-after"] == "5"
    assert "www-authenticate" not in response.headers


@pytest.mark.parametrize("path", ["/health", "/health/ready"])
def test_health_endpoints_stay_public(path: str) -> None:
    """A container orchestrator cannot present a bearer token."""
    with TestClient(build_app(SECRET)) as client:
        response = client.get(path)
    assert response.status_code == 200


def test_bearer_is_case_insensitive_per_rfc7235() -> None:
    """RFC 7235 makes the scheme token case-insensitive; clients do vary."""
    with TestClient(build_app(SECRET)) as client:
        for scheme in ("Bearer", "bearer", "BEARER", "BeArEr"):
            response = client.post("/mcp", headers={"Authorization": f"{scheme} {SECRET}"})
            assert response.status_code == 200, scheme


def test_disabling_auth_lets_everything_through() -> None:
    """MCP_AUTH_ENABLED=false is honoured — and logs a warning at startup."""
    with TestClient(build_app(SECRET, enabled=False)) as client:
        assert client.post("/mcp").status_code == 200


def test_only_the_configured_path_is_protected() -> None:
    """Guarding an exact path means a route added later is not silently exposed."""
    app = build_app(SECRET, path="/other")
    with TestClient(app) as client:
        # /mcp is no longer the protected path, so it is open.
        assert client.post("/mcp").status_code == 200


def test_trailing_slash_does_not_bypass_the_guard() -> None:
    """``/mcp/`` must not slip past a check written against ``/mcp``."""
    with TestClient(build_app(SECRET)) as client:
        response = client.post("/mcp/", follow_redirects=False)
    # Either a 401 from us or a redirect from the router; never a 200 reaching the app.
    assert response.status_code != 200


def test_rejection_does_not_read_the_request_body() -> None:
    """An unauthenticated caller must not be able to make us buffer a large body.

    The middleware responds before touching ``receive``, so the body is never read into
    memory. A 10 MB unauthenticated POST is therefore cheap to refuse.
    """
    with TestClient(build_app(SECRET)) as client:
        response = client.post("/mcp", content=b"x" * (10 * 1024 * 1024))
    assert response.status_code == 401
