"""Environment-driven configuration (L1).

Everything the server does is configurable here and nowhere else; there is no code path
that reads ``os.environ`` directly. Validation is deliberately aggressive: a
misconfigured security control is worse than a server that refuses to start, so bad
*configuration* is fatal at import time.

The one thing that is **not** fatal is an unreachable database. It is external and
outside our control; see ``app/api/health.py`` for why failing fast on it would turn a
database blip into a container restart loop.
"""

from __future__ import annotations

import enum
import functools
import re
from collections.abc import Iterable
from typing import Annotated, Any, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.exceptions import ConfigurationError

# Values shipped in .env.example. If one of these reaches production it means nobody
# set a real secret, so we refuse to start rather than accept a publicly known token.
_PLACEHOLDER_SECRETS = frozenset(
    {
        "replace-with-a-long-random-secret",
        "replace-with-secure-secret",
        "changeme",
        "change-me",
        "secret",
        "password",
    }
)

MIN_SECRET_LENGTH = 32

# asyncpg's client-side timeout cancels a query by opening a *new* connection to send a
# cancel request, and terminates the connection if that fails. So PostgreSQL's own
# statement_timeout must fire first: it kills the query and leaves the connection
# usable. This is the margin, in seconds, by which the client timeout trails the server.
CLIENT_TIMEOUT_MARGIN_SECONDS = 5


class Capability(enum.StrEnum):
    """What this deployment is allowed to do.

    Split three ways rather than one ``READ_ONLY`` boolean because "let the agent insert
    a row" and "let the agent run DDL" are different risk decisions; collapsing them
    forces operators to pick the unsafe option to get the safe-ish one.
    """

    READ = "read"
    WRITE = "write"
    ADMIN = "admin"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        # Secrets must never be rendered by an accidental repr() or a structlog event.
        hide_input_in_errors=True,
    )

    # --- required ---------------------------------------------------------------------

    database_url: SecretStr = Field(
        default=SecretStr(""),
        description="PostgreSQL DSN, e.g. postgresql://user:pass@host:5432/db",
    )
    platform_database_url: SecretStr = Field(
        default=SecretStr(""),
        description="Neon platform database DSN storing Brandlocus metadata.",
    )
    encryption_master_key: SecretStr = Field(
        default=SecretStr(""),
        description="Master key used to decrypt target database connection strings.",
    )
    mcp_secret: SecretStr = Field(
        default=SecretStr(""),
        description="Bearer token(s) for the /mcp endpoint. Comma-separated to rotate.",
    )

    # --- transport --------------------------------------------------------------------

    mcp_host: str = "0.0.0.0"  # noqa: S104 - binding all interfaces is the point in a container
    mcp_port: int = Field(default=8000, ge=1, le=65535)
    mcp_path: str = "/mcp"
    mcp_auth_enabled: bool = True
    mcp_stateless_http: bool = False
    mcp_json_response: bool = False

    # Empty means "accept any Host/Origin", which is correct behind a reverse proxy that
    # terminates TLS and sets the public hostname. Populate to lock the server down.
    mcp_allowed_hosts: str = ""
    mcp_allowed_origins: str = ""

    max_concurrent_requests: int = Field(default=8, ge=1, le=1024)

    # --- database ---------------------------------------------------------------------

    database_pool_min_size: int = Field(default=0, ge=0, le=100)
    database_pool_max_size: int = Field(default=10, ge=1, le=100)
    database_acquire_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    database_statement_cache_size: int = Field(default=100, ge=0)
    database_ssl_mode: Literal[
        "disable", "allow", "prefer", "require", "verify-ca", "verify-full"
    ] = "prefer"
    database_ssl_root_cert: str = ""
    pgbouncer_transaction_mode: bool = False

    # --- limits and timeouts ----------------------------------------------------------

    query_timeout_seconds: int = Field(default=30, ge=1, le=3600)
    statement_timeout_ms: int = Field(default=15_000, ge=100, le=3_600_000)
    # The most a write tool's statement_timeout_ms argument may ask for. Unset means
    # STATEMENT_TIMEOUT_MS, i.e. a call can shorten the timeout but never extend it.
    max_statement_timeout_ms: int | None = Field(default=None, ge=100, le=3_600_000)
    lock_timeout_ms: int = Field(default=5_000, ge=100, le=600_000)
    idle_in_transaction_timeout_ms: int = Field(default=60_000, ge=1_000)
    temp_file_limit_kb: int = Field(default=1_048_576, ge=1024)
    work_mem_kb: int = Field(default=16_384, ge=64)

    max_result_rows: int = Field(default=1_000, ge=1, le=1_000_000)
    max_result_bytes: int = Field(default=1_048_576, ge=4096)
    max_cell_chars: int = Field(default=4_096, ge=64)
    max_query_length: int = Field(default=50_000, ge=16, le=10_000_000)

    # --- policy -----------------------------------------------------------------------

    read_only: bool = True
    enable_dangerous_tools: bool = False
    allow_ddl: bool = False

    # Empty means "every non-system schema". Populate to stop a read-only server from
    # happily dumping, say, an auth schema.
    allowed_schemas: str = ""

    # Schemas an HTTP API (PostgREST/Supabase) serves directly. Empty means detect them
    # from the database: pgrst.db_schemas on the authenticator role, else the Supabase
    # default when its anon/authenticated roles exist.
    api_exposed_schemas: str = ""

    # Where backup_rows / delete_rows(backup=true) keep their copies. Created and locked
    # down by the server; never in any allow-list.
    managed_backup_schema: str = "mcp_backups"

    # --- operations -------------------------------------------------------------------

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["json", "console"] = "json"
    log_sql: bool = False
    shutdown_grace_seconds: float = Field(default=10.0, ge=0, le=300)
    readiness_cache_seconds: float = Field(default=5.0, ge=0, le=60)

    # --- validators -------------------------------------------------------------------

    @model_validator(mode="before")
    @classmethod
    def _fill_database_url_from_platform(cls, data: Any) -> Any:
        if isinstance(data, dict):
            db_url = data.get("database_url") or data.get("DATABASE_URL")
            platform_url = data.get("platform_database_url") or data.get("PLATFORM_DATABASE_URL")
            if not db_url and platform_url:
                data["database_url"] = platform_url

            target_url = str(data.get("database_url") or "")
            if "-pooler" in target_url or ":6543" in target_url:
                if "pgbouncer_transaction_mode" not in data and "PGBOUNCER_TRANSACTION_MODE" not in data:
                    data["pgbouncer_transaction_mode"] = True
        return data

    @field_validator("database_url")
    @classmethod
    def _check_dsn(cls, value: SecretStr) -> SecretStr:
        dsn = value.get_secret_value().strip()
        if not dsn:
            raise ValueError("DATABASE_URL or PLATFORM_DATABASE_URL must not be empty")
        # A SQLAlchemy-style DSN is the single most common paste error here, and asyncpg
        # rejects it with an opaque message, so name the fix explicitly.
        if "+" in dsn.split("://", 1)[0]:
            raise ValueError(
                "DATABASE_URL must be a plain libpq DSN, not a SQLAlchemy one. "
                "Use 'postgresql://user:pass@host:5432/db' "
                "(drop the '+asyncpg' / '+psycopg2' driver suffix)."
            )
        if not dsn.startswith(("postgresql://", "postgres://")):
            raise ValueError("DATABASE_URL must start with postgresql:// or postgres://")
        return value

    @field_validator("allowed_schemas")
    @classmethod
    def _check_allowed_schemas(cls, value: str) -> str:
        # The classic paste error: several variables typed onto one line, so the flags
        # meant to enable DDL land inside the schema list instead. Left alone, that
        # yields one schema named "public ALLOW_DDL" — every real schema is refused and
        # the flags stay off — so name the fix rather than start in that state.
        misplaced = find_misplaced_settings(value.split(","))
        if misplaced:
            raise ValueError(
                "ALLOWED_SCHEMAS must list schema names only, but it also contains "
                f"{', '.join(misplaced)}, which are separate settings. Set each as its "
                "own variable, for example ALLOWED_SCHEMAS=public, ALLOW_DDL=true and "
                "ENABLE_DANGEROUS_TOOLS=true on separate lines."
            )
        return value

    @field_validator("max_statement_timeout_ms", mode="before")
    @classmethod
    def _blank_means_unset(cls, value: Any) -> Any:
        # `MAX_STATEMENT_TIMEOUT_MS=` (as in .env.example) means "not set", not "0".
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("managed_backup_schema")
    @classmethod
    def _check_backup_schema(cls, value: str) -> str:
        # Interpolated (quoted) into server-generated DDL, so it is held to the plainest
        # identifier shape rather than relying on quoting alone.
        if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", value) or value.startswith("pg_"):
            raise ValueError(
                "MANAGED_BACKUP_SCHEMA must be a lower-case identifier (letters, digits, "
                "underscores) that does not start with pg_."
            )
        if value in ("public", "information_schema"):
            raise ValueError("MANAGED_BACKUP_SCHEMA must be a schema of its own.")
        return value

    @field_validator("mcp_path")
    @classmethod
    def _check_path(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("MCP_PATH must start with '/'")
        return value.rstrip("/") or "/"

    @model_validator(mode="after")
    def _check_invariants(self) -> Settings:
        if self.database_pool_min_size > self.database_pool_max_size:
            raise ValueError(
                "DATABASE_POOL_MIN_SIZE must be <= DATABASE_POOL_MAX_SIZE "
                f"(got {self.database_pool_min_size} > {self.database_pool_max_size})"
            )

        # See CLIENT_TIMEOUT_MARGIN_SECONDS: PostgreSQL must give up before asyncpg does.
        if self.statement_timeout_ms / 1000 >= self.query_timeout_seconds:
            raise ValueError(
                "STATEMENT_TIMEOUT_MS must be below QUERY_TIMEOUT_SECONDS so PostgreSQL "
                "cancels the query before the client does (a client-side cancel churns "
                f"connections). Got statement_timeout={self.statement_timeout_ms}ms, "
                f"query_timeout={self.query_timeout_seconds}s; try "
                f"QUERY_TIMEOUT_SECONDS="
                f"{int(self.statement_timeout_ms / 1000) + CLIENT_TIMEOUT_MARGIN_SECONDS}."
            )

        if (
            self.max_statement_timeout_ms is not None
            and self.max_statement_timeout_ms < self.statement_timeout_ms
        ):
            raise ValueError(
                "MAX_STATEMENT_TIMEOUT_MS is the most a single call may ask for, so it must "
                f"be at least STATEMENT_TIMEOUT_MS ({self.statement_timeout_ms})."
            )

        if self.max_concurrent_requests > self.database_pool_max_size:
            raise ValueError(
                "MAX_CONCURRENT_REQUESTS must not exceed DATABASE_POOL_MAX_SIZE, or "
                "concurrent tool calls degrade into opaque connection-acquire timeouts "
                f"({self.max_concurrent_requests} > {self.database_pool_max_size})."
            )

        if self.mcp_auth_enabled:
            is_platform_mode = bool(
                self.platform_database_url.get_secret_value().strip()
                and self.encryption_master_key.get_secret_value().strip()
            )
            secrets = self.secrets
            if not secrets and not is_platform_mode:
                raise ValueError(
                    "MCP_SECRET is required when MCP_AUTH_ENABLED is true. Generate one "
                    "with: python -c \"import secrets; print(secrets.token_urlsafe(48))\""
                )
            for secret in secrets:
                if secret.lower() in _PLACEHOLDER_SECRETS:
                    raise ValueError(
                        "MCP_SECRET is set to a placeholder value from .env.example. "
                        "Generate a real one before deploying."
                    )
                if len(secret) < MIN_SECRET_LENGTH:
                    raise ValueError(
                        f"each MCP_SECRET must be at least {MIN_SECRET_LENGTH} characters "
                        f"(got {len(secret)})"
                    )

        needs_ca = self.database_ssl_mode in ("verify-ca", "verify-full")
        if needs_ca and not self.database_ssl_root_cert:
            raise ValueError(
                f"DATABASE_SSL_MODE={self.database_ssl_mode} requires "
                "DATABASE_SSL_ROOT_CERT to point at a CA bundle inside the container."
            )

        return self

    # --- derived ----------------------------------------------------------------------

    @property
    def secrets(self) -> tuple[str, ...]:
        """Accepted bearer tokens.

        A tuple rather than one value so a secret can be rotated by appending the new
        one, redeploying, moving clients over, then removing the old one — no downtime.
        """
        raw = self.mcp_secret.get_secret_value()
        return tuple(part.strip() for part in raw.split(",") if part.strip())

    @property
    def allowed_schema_list(self) -> tuple[str, ...]:
        return tuple(part.strip() for part in self.allowed_schemas.split(",") if part.strip())

    @property
    def api_exposed_schema_list(self) -> tuple[str, ...]:
        return tuple(part.strip() for part in self.api_exposed_schemas.split(",") if part.strip())

    @property
    def allowed_host_list(self) -> tuple[str, ...]:
        return tuple(part.strip() for part in self.mcp_allowed_hosts.split(",") if part.strip())

    @property
    def allowed_origin_list(self) -> tuple[str, ...]:
        return tuple(part.strip() for part in self.mcp_allowed_origins.split(",") if part.strip())

    @property
    def client_query_timeout(self) -> float:
        """The asyncpg-side timeout, always above PostgreSQL's statement_timeout."""
        return float(self.query_timeout_seconds)

    def redaction_targets(self) -> tuple[str, ...]:
        """Literal secret values the log redactor must scrub wherever they appear."""
        targets = [self.database_url.get_secret_value(), *self.secrets]
        dsn = self.database_url.get_secret_value()
        # The password alone is worth scrubbing: it shows up in asyncpg error text
        # without the surrounding DSN.
        if "@" in dsn and "://" in dsn:
            userinfo = dsn.split("://", 1)[1].split("@", 1)[0]
            if ":" in userinfo:
                password = userinfo.split(":", 1)[1]
                if password:
                    targets.append(password)
        return tuple(t for t in targets if t)


def enabled_capabilities(settings: Settings) -> frozenset[Capability]:
    """Which tool groups this configuration turns on.

    Kept as a pure function of settings, separately unit-tested across every flag
    combination, so the tool surface is a property of configuration rather than of
    scattered ``if`` statements inside tool modules.
    """
    caps = {Capability.READ}
    if not settings.read_only:
        caps.add(Capability.WRITE)
        if settings.allow_ddl and settings.enable_dangerous_tools:
            caps.add(Capability.ADMIN)
    return frozenset(caps)


@functools.cache
def _setting_names() -> frozenset[str]:
    return frozenset(name.upper() for name in Settings.model_fields)


def _setting_name(word: str) -> str | None:
    """The setting a word names, if it is one of this server's variables.

    Deliberately narrow so a real schema is never mistaken for a setting: only this
    server's own variable names written in upper case (``ALLOW_DDL``), or anything in
    ``NAME=value`` form. Only the name is returned, never the value, because values
    such as ``MCP_SECRET=...`` must not reach an error message or a log line.
    """
    name, has_value, _ = word.partition("=")
    if has_value or (name.isupper() and name in _setting_names()):
        # A bare "=value" has no name to report, and the word itself is the value.
        return name or "="
    return None


def _words(entry: str) -> list[str]:
    """Split an allow-list entry into words, keeping ``NAME = value`` as one word.

    Without joining, the value of ``MCP_SECRET = s3cret`` would be a word of its own:
    kept as a schema name, and shown wherever the allow-list is.
    """
    return re.sub(r"\s*=\s*", "=", entry).split()


def find_misplaced_settings(entries: Iterable[str]) -> tuple[str, ...]:
    """Server settings that ended up inside a schema allow-list."""
    return tuple(
        name
        for entry in entries
        for word in _words(entry)
        if (name := _setting_name(word)) is not None
    )


def sanitize_schema_list(
    entries: Iterable[str | None],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Separate real schema names from settings stored in a schema allow-list.

    For allow-lists that come from the control plane, where failing to start is not an
    option. Returns ``(schemas, ignored)``. Ignored names grant nothing; a setting typed
    into a schema field is never interpreted as permission.

    An entry is split on whitespace only when it contains a setting, because whitespace
    is legal in a quoted schema name and splitting every entry would turn one oddly
    named schema into several unrelated ones.
    """
    schemas: list[str] = []
    ignored: list[str] = []
    for entry in entries:
        # A TEXT[] can hold NULL elements; they name nothing.
        if not isinstance(entry, str) or not entry.strip():
            continue
        entry = entry.strip()
        words = _words(entry)
        names = [_setting_name(word) for word in words]
        if any(names):
            ignored.extend(name for name in names if name)
            candidates = [word for word, name in zip(words, names, strict=True) if not name]
        else:
            candidates = [entry]
        schemas.extend(c for c in candidates if c not in schemas)
    return tuple(schemas), tuple(ignored)


Annotated_Settings = Annotated[Settings, "validated application settings"]


def load_settings() -> Settings:
    """Build settings from the environment, converting failure into a fatal error.

    Pydantic's ``ValidationError`` message can embed offending input, so it is caught and
    re-raised as a :class:`ConfigurationError` carrying only field names and reasons.
    """
    try:
        return Settings()
    except Exception as exc:
        raise ConfigurationError(_format_validation_error(exc)) from None


def _format_validation_error(exc: Exception) -> str:
    errors = getattr(exc, "errors", None)
    if not callable(errors):
        return f"invalid configuration: {exc}"
    lines = ["Invalid configuration:"]
    for err in errors():
        location = ".".join(str(p) for p in err.get("loc", ())) or "(root)"
        lines.append(f"  - {location.upper()}: {err.get('msg', 'invalid')}")
    return "\n".join(lines)
