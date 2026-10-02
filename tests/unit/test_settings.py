"""Configuration validation.

Bad configuration must be fatal at startup, because a misconfigured security control is
worse than a server that refuses to start. These tests pin the invariants that would
otherwise fail silently in production.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config.settings import (
    Capability,
    Settings,
    enabled_capabilities,
    load_settings,
    sanitize_schema_list,
)
from app.exceptions import ConfigurationError
from tests.conftest import DUMMY_DSN, TEST_SECRET, make_settings

pytestmark = pytest.mark.unit


# --- defaults --------------------------------------------------------------------------


def test_defaults_are_safe() -> None:
    """The default posture must be the restrictive one.

    An operator who sets only DATABASE_URL and MCP_SECRET should get a server that cannot
    write, cannot run DDL, and caps its output.
    """
    settings = make_settings()
    assert settings.read_only is True
    assert settings.enable_dangerous_tools is False
    assert settings.allow_ddl is False
    assert settings.mcp_auth_enabled is True
    assert settings.log_sql is False
    assert settings.mcp_host == "0.0.0.0"
    assert settings.max_result_rows == 1_000


# --- secret ----------------------------------------------------------------------------


def test_missing_secret_is_fatal_when_auth_is_enabled() -> None:
    with pytest.raises(ValidationError, match="MCP_SECRET is required"):
        Settings(database_url=DUMMY_DSN, mcp_secret="")  # type: ignore[arg-type]


def test_short_secret_is_rejected() -> None:
    with pytest.raises(ValidationError, match="at least 32 characters"):
        make_settings(mcp_secret="tooshort")


@pytest.mark.parametrize(
    "placeholder",
    ["replace-with-a-long-random-secret", "changeme", "CHANGEME", "secret", "password"],
)
def test_placeholder_secrets_from_the_example_file_are_rejected(placeholder: str) -> None:
    """A secret copied verbatim out of .env.example is publicly known."""
    with pytest.raises(ValidationError, match="placeholder"):
        make_settings(mcp_secret=placeholder)


def test_secret_can_be_omitted_when_auth_is_disabled() -> None:
    settings = make_settings(mcp_secret="", mcp_auth_enabled=False)
    assert settings.secrets == ()


def test_comma_separated_secrets_support_zero_downtime_rotation() -> None:
    old, new = "old-secret-aaaaaaaaaaaaaaaaaaaaaaaaaa", "new-secret-bbbbbbbbbbbbbbbbbbbbbbbbbb"
    settings = make_settings(mcp_secret=f"{old},{new}")
    assert settings.secrets == (old, new)


def test_every_secret_in_a_list_is_validated() -> None:
    """A rotation must not be a way to smuggle in a weak secret."""
    with pytest.raises(ValidationError, match="at least 32 characters"):
        make_settings(mcp_secret=f"{TEST_SECRET},short")


# --- DSN -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "dsn",
    [
        "postgresql+asyncpg://u:p@h:5432/d",
        "postgresql+psycopg2://u:p@h:5432/d",
        "postgres+asyncpg://u:p@h:5432/d",
    ],
)
def test_sqlalchemy_style_dsn_is_rejected_with_a_useful_message(dsn: str) -> None:
    """The most common paste error. asyncpg rejects these with an opaque message, so we
    name the fix instead."""
    with pytest.raises(ValidationError, match="SQLAlchemy"):
        make_settings(database_url=dsn)


@pytest.mark.parametrize("dsn", ["mysql://u:p@h/d", "http://example.com", "just-a-string", ""])
def test_non_postgres_dsn_is_rejected(dsn: str) -> None:
    with pytest.raises(ValidationError):
        make_settings(database_url=dsn)


@pytest.mark.parametrize("dsn", ["postgresql://u:p@h:5432/d", "postgres://u:p@h:5432/d"])
def test_valid_dsn_schemes_are_accepted(dsn: str) -> None:
    make_settings(database_url=dsn)


# --- invariants ------------------------------------------------------------------------


def test_pool_min_may_not_exceed_pool_max() -> None:
    with pytest.raises(ValidationError, match="POOL_MIN_SIZE"):
        make_settings(database_pool_min_size=20, database_pool_max_size=5)


def test_statement_timeout_must_fire_before_the_client_timeout() -> None:
    """PostgreSQL must give up first.

    asyncpg's client-side timeout cancels a query by opening a *new* connection to send a
    cancel request, and terminates the connection if that fails. Letting the client time
    out first therefore churns connections instead of just cancelling a query.
    """
    with pytest.raises(ValidationError, match="STATEMENT_TIMEOUT_MS must be below"):
        make_settings(statement_timeout_ms=60_000, query_timeout_seconds=30)

    # And the ordering the validator wants is accepted.
    make_settings(statement_timeout_ms=15_000, query_timeout_seconds=30)


def test_concurrency_limit_may_not_exceed_the_pool_size() -> None:
    """Otherwise over-subscription surfaces as opaque connection-acquire timeouts rather
    than a clear "at capacity" answer."""
    with pytest.raises(ValidationError, match="MAX_CONCURRENT_REQUESTS"):
        make_settings(max_concurrent_requests=50, database_pool_max_size=10)


def test_verify_full_tls_requires_a_ca_certificate() -> None:
    """``verify-ca``/``verify-full`` without a CA bundle silently verifies nothing."""
    with pytest.raises(ValidationError, match="DATABASE_SSL_ROOT_CERT"):
        make_settings(database_ssl_mode="verify-full")
    make_settings(database_ssl_mode="verify-full", database_ssl_root_cert="/certs/ca.pem")


def test_mcp_path_must_be_absolute() -> None:
    with pytest.raises(ValidationError, match="must start with"):
        make_settings(mcp_path="mcp")


def test_mcp_path_trailing_slash_is_normalised() -> None:
    assert make_settings(mcp_path="/mcp/").mcp_path == "/mcp"


# --- derived values --------------------------------------------------------------------


def test_list_valued_settings_are_parsed_and_trimmed() -> None:
    settings = make_settings(
        allowed_schemas=" public , reporting ",
        mcp_allowed_hosts="mcp.example.com, mcp.example.com:*",
    )
    assert settings.allowed_schema_list == ("public", "reporting")
    assert settings.allowed_host_list == ("mcp.example.com", "mcp.example.com:*")


def test_empty_list_settings_yield_empty_tuples() -> None:
    settings = make_settings()
    assert settings.allowed_schema_list == ()
    assert settings.allowed_host_list == ()
    assert settings.allowed_origin_list == ()


# --- schema allow-list hygiene ---------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        # Exactly what a deployment ended up with: three variables on one line, read as
        # a single schema named "public ENABLE_DANGEROUS_TOOLS ALLOW_DDL".
        "public ENABLE_DANGEROUS_TOOLS ALLOW_DDL",
        "public ENABLE_DANGEROUS_TOOLS=true ALLOW_DDL=true",
        "public,ALLOW_DDL=true",
    ],
)
def test_settings_pasted_into_allowed_schemas_are_fatal(value: str) -> None:
    """Starting would refuse every real schema while leaving the flags off."""
    with pytest.raises(ValidationError, match="separate settings") as excinfo:
        make_settings(allowed_schemas=value)
    assert "ALLOW_DDL" in str(excinfo.value)


def test_misplaced_setting_error_never_echoes_a_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", DUMMY_DSN)
    monkeypatch.setenv("MCP_SECRET", TEST_SECRET)
    monkeypatch.setenv("ALLOWED_SCHEMAS", "public MCP_SECRET=leaked-secret-value")

    with pytest.raises(ConfigurationError) as excinfo:
        load_settings()

    message = excinfo.value.message
    assert "ALLOWED_SCHEMAS" in message
    assert "MCP_SECRET" in message
    assert "leaked-secret-value" not in message


def test_schema_names_that_resemble_settings_are_still_schemas() -> None:
    """Only this server's variable names in upper case, or NAME=value, count as settings."""
    settings = make_settings(allowed_schemas="read_only, allow_ddl, sales eu")
    assert settings.allowed_schema_list == ("read_only", "allow_ddl", "sales eu")


def test_sanitize_recovers_the_schemas_from_a_list_with_settings_in_it() -> None:
    schemas, ignored = sanitize_schema_list(["public ENABLE_DANGEROUS_TOOLS ALLOW_DDL"])
    assert schemas == ("public",)
    assert ignored == ("ENABLE_DANGEROUS_TOOLS", "ALLOW_DDL")


def test_sanitize_reports_setting_names_but_never_their_values() -> None:
    schemas, ignored = sanitize_schema_list(["reporting MCP_SECRET=leaked-secret-value"])
    assert schemas == ("reporting",)
    assert ignored == ("MCP_SECRET",)


@pytest.mark.parametrize(
    "entry",
    [
        "reporting MCP_SECRET = leaked-secret-value",
        "reporting MCP_SECRET= leaked-secret-value",
        "reporting MCP_SECRET =leaked-secret-value",
    ],
)
def test_sanitize_keeps_a_spaced_value_with_its_setting(entry: str) -> None:
    """Otherwise the value becomes a schema name, shown wherever the list is."""
    schemas, ignored = sanitize_schema_list([entry])
    assert schemas == ("reporting",)
    assert ignored == ("MCP_SECRET",)


@pytest.mark.parametrize("entry", ["reporting =leaked-secret-value", "=leaked-secret-value"])
def test_sanitize_never_keeps_or_reports_a_value(entry: str) -> None:
    """Ambiguous input may lose a schema (narrower is safe) but never surfaces a value."""
    schemas, ignored = sanitize_schema_list([entry])
    assert "leaked-secret-value" not in " ".join(schemas + ignored)


def test_sanitize_skips_null_array_elements() -> None:
    assert sanitize_schema_list([None, "public"]) == (("public",), ())


def test_spaced_setting_in_env_allow_list_is_fatal_without_echoing_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", DUMMY_DSN)
    monkeypatch.setenv("MCP_SECRET", TEST_SECRET)
    monkeypatch.setenv("ALLOWED_SCHEMAS", "public MCP_SECRET = leaked-secret-value")

    with pytest.raises(ConfigurationError) as excinfo:
        load_settings()

    message = excinfo.value.message
    assert "MCP_SECRET" in message
    assert "leaked-secret-value" not in message


def test_sanitize_leaves_a_clean_list_alone() -> None:
    """Whitespace is legal in a quoted schema name, so a clean entry is never split."""
    schemas, ignored = sanitize_schema_list(["public", " reporting ", "", "sales eu", "public"])
    assert schemas == ("public", "reporting", "sales eu")
    assert ignored == ()


def test_sanitize_can_leave_nothing() -> None:
    """The caller decides the fallback; settings alone never become a schema."""
    assert sanitize_schema_list(["ALLOW_DDL ENABLE_DANGEROUS_TOOLS"]) == (
        (),
        ("ALLOW_DDL", "ENABLE_DANGEROUS_TOOLS"),
    )


def test_redaction_targets_include_the_dsn_and_its_password() -> None:
    """The password alone matters: asyncpg error text can carry it without the DSN."""
    settings = make_settings(database_url="postgresql://user:sup3rs3cret@host:5432/db")
    targets = settings.redaction_targets()
    assert "postgresql://user:sup3rs3cret@host:5432/db" in targets
    assert "sup3rs3cret" in targets
    assert TEST_SECRET in targets


# --- capabilities ----------------------------------------------------------------------


def test_read_only_grants_only_the_read_capability() -> None:
    assert enabled_capabilities(make_settings(read_only=True)) == frozenset({Capability.READ})


def test_disabling_read_only_grants_write() -> None:
    caps = enabled_capabilities(make_settings(read_only=False))
    assert caps == frozenset({Capability.READ, Capability.WRITE})


def test_admin_needs_both_ddl_and_dangerous_tools() -> None:
    """Two independent switches, so neither alone escalates to schema changes."""
    only_ddl = make_settings(read_only=False, allow_ddl=True)
    only_dangerous = make_settings(read_only=False, enable_dangerous_tools=True)
    both = make_settings(read_only=False, allow_ddl=True, enable_dangerous_tools=True)

    assert Capability.ADMIN not in enabled_capabilities(only_ddl)
    assert Capability.ADMIN not in enabled_capabilities(only_dangerous)
    assert Capability.ADMIN in enabled_capabilities(both)


def test_read_only_overrides_ddl_flags_entirely() -> None:
    """READ_ONLY is the outermost switch; nothing below it can re-enable writes."""
    caps = enabled_capabilities(
        make_settings(read_only=True, allow_ddl=True, enable_dangerous_tools=True)
    )
    assert caps == frozenset({Capability.READ})


# --- load_settings ---------------------------------------------------------------------


def test_load_settings_reports_field_names_without_echoing_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A configuration error must name the field but never quote the bad value.

    pydantic's own ``ValidationError`` can embed input, and this message is printed to
    stderr where it lands in a deploy log.
    """
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:leaked-password@h:5432/d")
    monkeypatch.setenv("MCP_SECRET", "way-too-short")

    with pytest.raises(ConfigurationError) as excinfo:
        load_settings()

    message = excinfo.value.message
    assert "MCP_SECRET" in message
    assert "leaked-password" not in message
    assert "way-too-short" not in message
