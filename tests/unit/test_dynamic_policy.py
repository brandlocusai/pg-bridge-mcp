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


async def test_dynamic_tools_list_filters_write_tools_for_read_only_caller():
    settings = make_settings(
        read_only=True,
        platform_database_url="postgresql://test:test@localhost/test",
    )
    from app.lifecycle import AppState
    from app.mcpsrv.server import create_mcp_server

    mcp = create_mcp_server(settings, AppState(), db_factory=object)

    # 1. When caller principal has read_only=True, write tools are NOT exposed
    tok_ro = current_principal.set(
        Principal(
            kind="developer_token",
            token_id="tok-ro",
            user_id="usr-ro",
            connection_id="conn-ro",
            read_only=True,
            allowed_schemas=("public",),
        )
    )
    try:
        tools = await mcp.list_tools()
        tool_names = {t.name for t in tools}
        assert "insert_rows" not in tool_names
        assert "update_rows" not in tool_names
        assert "delete_rows" not in tool_names
        assert "read_table" in tool_names
        assert "execute_sql" in tool_names
    finally:
        current_principal.reset(tok_ro)

    # 2. When caller principal has read_only=False, write tools ARE exposed
    tok_rw = current_principal.set(
        Principal(
            kind="developer_token",
            token_id="tok-rw",
            user_id="usr-rw",
            connection_id="conn-rw",
            read_only=False,
            allowed_schemas=("public",),
        )
    )
    try:
        tools_rw = await mcp.list_tools()
        tool_names_rw = {t.name for t in tools_rw}
        assert "insert_rows" in tool_names_rw
        assert "update_rows" in tool_names_rw
        assert "delete_rows" in tool_names_rw
    finally:
        current_principal.reset(tok_rw)

