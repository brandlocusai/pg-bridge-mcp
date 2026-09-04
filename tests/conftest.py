"""Shared fixtures.

Deliberately minimal at this level. Everything that needs a database lives under
``tests/integration`` with its own conftest, so the unit and security suites import
nothing that could fail without PostgreSQL installed.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from app.config.settings import Settings

# A valid-looking DSN that points nowhere. Used wherever settings must be constructed but
# no connection is made.
DUMMY_DSN = "postgresql://mcp:pw@db.invalid:5432/appdb"

# 40 characters, so it passes the minimum-length validator without being a placeholder
# value the settings layer rejects.
TEST_SECRET = "test-secret-abcdefghijklmnopqrstuvwxyz01"


def make_settings(**overrides: object) -> Settings:
    """Build validated settings for a test.

    Keyword overrides go straight to the model, so a test can express exactly the
    configuration it cares about without an env-var dance.
    """
    values: dict[str, object] = {
        "database_url": DUMMY_DSN,
        "mcp_secret": TEST_SECRET,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture(autouse=True)
def _isolate_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Stop the developer's own environment from leaking into tests.

    ``Settings`` reads the environment and a ``.env`` file, so a real ``READ_ONLY=false``
    or ``MCP_SECRET`` in the shell would silently change what these tests assert. Every
    variable the settings model recognises is cleared, and the ``.env`` file is disabled.
    """
    for key in list(os.environ):
        if key.upper() in {name.upper() for name in Settings.model_fields}:
            monkeypatch.delenv(key, raising=False)
    # `model_config` is a SettingsConfigDict (a plain dict), so this is setitem rather
    # than setattr. `None` means "no dotenv file", so a developer's local .env cannot
    # participate in a test's configuration.
    monkeypatch.setitem(Settings.model_config, "env_file", None)
    yield
