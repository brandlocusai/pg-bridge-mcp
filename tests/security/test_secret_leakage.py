"""Secrets must not reach logs, error messages, or public endpoints.

Structured logging is an exfiltration path if it is not filtered: asyncpg error text can
carry a DSN, and a stray ``repr()`` of settings would print everything. The redactor is
defence in depth rather than the primary control — the primary control is not putting
secrets in log events — but it catches the cases nobody anticipated.
"""

from __future__ import annotations

import json

import pytest

from app.config.logging import configure_logging, get_logger
from app.observability.redact import REDACTED, Redactor, fingerprint, truncate_sql
from tests.conftest import make_settings

pytestmark = pytest.mark.security

DSN = "postgresql://mcpuser:hunter2-very-secret@db.internal:5432/appdb"
PASSWORD = "hunter2-very-secret"
SECRET = "bearer-token-abcdefghijklmnopqrstuvwxyz01"


@pytest.fixture
def redactor() -> Redactor:
    return Redactor((DSN, SECRET, PASSWORD))


# --- the redactor ----------------------------------------------------------------------


def test_literal_secret_values_are_replaced(redactor: Redactor) -> None:
    assert PASSWORD not in redactor.scrub_text(f"failed to connect with {PASSWORD}")
    assert SECRET not in redactor.scrub_text(f"token was {SECRET}")


def test_a_dsn_embedded_in_prose_is_redacted(redactor: Redactor) -> None:
    """asyncpg connection errors quote the DSN back at you."""
    scrubbed = redactor.scrub_text(f"could not connect to {DSN}: timeout")
    assert PASSWORD not in scrubbed
    assert REDACTED in scrubbed


def test_an_unknown_dsn_is_still_redacted_by_pattern() -> None:
    """A DSN we were never configured with — a second database, a copy-pasted
    connection string in a query — must also be caught."""
    scrubbed = Redactor(()).scrub_text(
        "connecting to postgresql://someone:othersecret@host:5432/db failed"
    )
    assert "othersecret" not in scrubbed
    assert REDACTED in scrubbed


@pytest.mark.parametrize(
    "key",
    ["authorization", "Authorization", "DATABASE_URL", "password", "mcp_secret", "token", "cookie"],
)
def test_sensitive_keys_are_redacted_regardless_of_value(key: str) -> None:
    """Some values do not look like secrets, so the key name has to be enough."""
    scrubbed = Redactor(())({}, "info", {key: "anything at all"})
    assert scrubbed[key] == REDACTED


def test_redaction_reaches_into_nested_structures(redactor: Redactor) -> None:
    event = {
        "outer": {"inner": [{"password": "x"}, f"text with {PASSWORD}"]},
        "tuple": (PASSWORD,),
    }
    scrubbed = redactor(({}), "info", event)
    rendered = json.dumps(scrubbed, default=str)
    assert PASSWORD not in rendered


def test_oversized_events_are_truncated() -> None:
    """A megabyte-long log line is its own kind of incident."""
    scrubbed = Redactor((), max_chars=100).scrub_text("z" * 10_000)
    assert len(scrubbed) < 200
    assert "truncated" in scrubbed


def test_short_values_are_not_treated_as_secrets() -> None:
    """A two-character secret would otherwise redact every occurrence of those
    characters anywhere in the logs, destroying their usefulness."""
    scrubbed = Redactor(("ab",)).scrub_text("a table named abacus")
    assert "abacus" in scrubbed


def test_fingerprint_is_short_and_not_reversible() -> None:
    """Failed auth attempts are logged by fingerprint so repeated attempts from one
    client can be correlated without writing the credential."""
    tag = fingerprint(SECRET)
    assert len(tag) == 12
    assert SECRET not in tag
    assert tag == fingerprint(SECRET)  # stable
    assert tag != fingerprint(SECRET + "x")


def test_sql_logging_is_truncated_and_collapsed() -> None:
    out = truncate_sql("SELECT\n  1,\n  2\nFROM t", limit=100)
    assert out == "SELECT 1, 2 FROM t"
    assert len(truncate_sql("SELECT " + "x," * 5000, limit=200)) < 260


# --- the configured logger -------------------------------------------------------------


# `configure_logging` deliberately clears the root handlers and installs its own
# stdout handler, which removes pytest's `caplog` handler along with them. So these
# tests read the *actually rendered* output via `capsys` rather than `caplog` — which
# also means they verify the real JSON a log shipper would receive, instead of the
# pre-render event dict.


def test_configured_logging_redacts_secrets_end_to_end(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The processor is wired into structlog, not merely available."""
    settings = make_settings(database_url=DSN, mcp_secret=SECRET, log_format="json")
    configure_logging(settings)
    get_logger("test").info("connection_attempt", dsn=DSN, note=f"secret is {SECRET}")

    output = capsys.readouterr().out
    assert output.strip(), "nothing was logged, so this assertion would be vacuous"
    assert PASSWORD not in output
    assert SECRET not in output
    # The event itself must survive redaction.
    assert "connection_attempt" in output


def test_startup_log_never_contains_the_dsn_or_secret(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``_log_startup`` records the effective configuration, which is the first thing
    read when a deployment misbehaves — and the easiest place to leak everything."""
    from app.main import _log_startup

    settings = make_settings(database_url=DSN, mcp_secret=SECRET)
    configure_logging(settings)
    _log_startup(get_logger("test"), settings)

    output = capsys.readouterr().out
    assert output.strip(), "nothing was logged, so this assertion would be vacuous"
    assert PASSWORD not in output
    assert SECRET not in output
    assert DSN not in output
    # It must still be useful: the non-secret facts are present.
    assert "read_only" in output
    assert "secrets_configured" in output


def test_settings_repr_does_not_expose_secrets() -> None:
    """``SecretStr`` is what makes an accidental repr() safe — including the one pydantic
    itself produces inside a validation error."""
    settings = make_settings(database_url=DSN, mcp_secret=SECRET)
    rendered = repr(settings) + str(settings)
    assert PASSWORD not in rendered
    assert SECRET not in rendered


def test_health_payloads_carry_no_connection_details() -> None:
    """``/health`` and ``/health/ready`` are unauthenticated by design, so their bodies
    are public documents."""
    from app.api.health import _not_ready
    from app.lifecycle import AppState

    response = _not_ready("database_unreachable", AppState(), detail="the database is not reachable")
    body = response.body.decode()
    for forbidden in (PASSWORD, "db.internal", "mcpuser", DSN):
        assert forbidden not in body
