"""Test dynamic per-tenant policy resolution based on caller principal."""

import pytest
from app.config.settings import Capability
from app.context import Principal, ToolDeps, current_principal
from app.exceptions import ReadOnlyViolationError
from app.sql.policy import validate_statement
from tests.conftest import make_settings


def test_dynamic_policy_switches_with_principal():
    settings = make_settings(read_only=True)
    deps = ToolDeps.from_settings(settings, frozenset({Capability.READ, Capability.WRITE}))

    # 1. With no principal (e.g. static / default), policy follows settings (read-only)
    assert deps.policy.read_only
    assert not deps.policy.allow_dml
    with pytest.raises(ReadOnlyViolationError):
        validate_statement("INSERT INTO users (name) VALUES ('alice')", deps.policy)

    # 2. When a principal with read_only=False is active (admin granted write access)
    tok = current_principal.set(
        Principal(
            kind="developer_token",
            token_id="tok-123",
            user_id="usr-123",
            connection_id="conn-123",
            read_only=False,
            allowed_schemas=("public",),
        )
    )
    try:
        assert not deps.policy.read_only
        assert deps.policy.allow_dml
        # DML is now permitted!
        parsed = validate_statement("INSERT INTO users (name) VALUES ('alice')", deps.policy)
        assert parsed.writes

        # Verify UPDATE is also permitted
        parsed_update = validate_statement("UPDATE users SET name = 'bob' WHERE id = 1", deps.policy)
        assert parsed_update.writes
    finally:
        current_principal.reset(tok)

    # 3. When a principal with read_only=True is active (read-only connection)
    tok_ro = current_principal.set(
        Principal(
            kind="developer_token",
            token_id="tok-456",
            user_id="usr-456",
            connection_id="conn-456",
            read_only=True,
            allowed_schemas=("public",),
        )
    )
    try:
        assert deps.policy.read_only
        assert not deps.policy.allow_dml
        with pytest.raises(ReadOnlyViolationError):
            validate_statement("INSERT INTO users (name) VALUES ('charlie')", deps.policy)
    finally:
        current_principal.reset(tok_ro)
