"""The tool surface, per configuration.

This is the file that makes "write tools are not registered when READ_ONLY=true" a
checked property rather than a claim in a README. It builds several servers in one
process, which is only possible because tools are attached by ``register()`` calls rather
than by import-time decorators — an import-time registration is cached, so the second
server would come up with no tools.

No database: a sentinel object stands in for the pool, because nothing here calls a tool,
only inspects what was registered.
"""

from __future__ import annotations

import pytest

from app.config.settings import Settings
from app.lifecycle import AppState
from app.mcpsrv.server import create_mcp_server, server_instructions
from tests.conftest import make_settings

pytestmark = pytest.mark.unit

READ_TOOLS = {
    # schema (10)
    "list_schemas",
    "list_tables",
    "describe_table",
    "list_columns",
    "list_indexes",
    "list_constraints",
    "list_foreign_keys",
    "list_views",
    "list_functions",
    "list_triggers",
    # data access and analysis (6)
    "execute_sql",
    "read_table",
    "query_table",
    "count_rows",
    "explain_query",
    "analyze_query",
    # database metadata (4)
    "database_info",
    "postgres_version",
    "list_extensions",
    "list_enum_types",
    # diagnostics (4)
    "database_health",
    "connection_stats",
    "table_stats",
    "index_stats",
}
WRITE_TOOLS = {
    "insert_rows",
    "update_rows",
    "delete_rows",
    # safe writes: transactions with a dry run, and managed backups
    "execute_transaction",
    "backup_rows",
    "backup_query",
    "list_backups",
    "restore_backup",
}
ALL_TOOLS = READ_TOOLS | WRITE_TOOLS


async def tool_names(settings: Settings) -> set[str]:
    mcp = create_mcp_server(settings, AppState(), db_factory=object)
    tools = await mcp.list_tools()
    return {tool.name for tool in tools}


async def tools_by_name(settings: Settings) -> dict[str, object]:
    mcp = create_mcp_server(settings, AppState(), db_factory=object)
    return {tool.name: tool for tool in await mcp.list_tools()}


# --- the surface itself ----------------------------------------------------------------


async def test_read_only_server_exposes_exactly_the_read_tools() -> None:
    """Frozen set, deliberately: an accidentally added or removed tool fails here."""
    assert await tool_names(make_settings(read_only=True)) == READ_TOOLS


async def test_writable_server_exposes_every_tool() -> None:
    assert await tool_names(make_settings(read_only=False)) == ALL_TOOLS


async def test_write_tools_are_absent_not_merely_disabled() -> None:
    """`tools/list` must reflect real capability.

    An agent that cannot see a tool never wastes a turn calling it. (This is honesty and
    UX; the safety layers are what actually prevent writes.)
    """
    names = await tool_names(make_settings(read_only=True))
    assert not (names & WRITE_TOOLS)


async def test_ddl_flags_do_not_change_the_tool_list() -> None:
    """ALLOW_DDL widens what execute_sql accepts; it adds no tools of its own."""
    base = await tool_names(make_settings(read_only=False))
    with_admin = await tool_names(
        make_settings(read_only=False, allow_ddl=True, enable_dangerous_tools=True)
    )
    assert base == with_admin


async def test_expected_tool_counts() -> None:
    assert len(READ_TOOLS) == 24
    assert len(ALL_TOOLS) == 32


# --- annotations -----------------------------------------------------------------------


async def test_no_destructive_tool_is_registered_on_a_read_only_server() -> None:
    """The inverse assertion: not just "the write tools are gone" but "nothing left
    claims it can destroy anything"."""
    tools = await tools_by_name(make_settings(read_only=True))
    destructive = [
        name
        for name, tool in tools.items()
        if getattr(tool, "annotations", None) and tool.annotations.destructive_hint  # type: ignore[attr-defined]
    ]
    assert destructive == []


async def test_mutating_tools_are_marked_destructive() -> None:
    """A client that surfaces a confirmation prompt relies on this hint being honest."""
    tools = await tools_by_name(make_settings(read_only=False))
    for name in ("update_rows", "delete_rows", "execute_transaction"):
        assert tools[name].annotations.destructive_hint is True, name  # type: ignore[attr-defined]


async def test_read_tools_declare_read_only_hint() -> None:
    tools = await tools_by_name(make_settings(read_only=True))
    # analyze_query genuinely executes the query, so it is excluded on purpose.
    for name in READ_TOOLS - {"analyze_query", "execute_sql"}:
        assert tools[name].annotations.read_only_hint is True, name  # type: ignore[attr-defined]


async def test_analyze_query_is_not_marked_read_only() -> None:
    """It runs the statement, so claiming otherwise would misrepresent its cost —
    EXPLAIN ANALYZE is exactly as expensive as running the query."""
    tools = await tools_by_name(make_settings(read_only=True))
    assert tools["analyze_query"].annotations.read_only_hint is not True  # type: ignore[attr-defined]


async def test_execute_sql_read_only_hint_tracks_the_server_mode() -> None:
    ro = await tools_by_name(make_settings(read_only=True))
    rw = await tools_by_name(make_settings(read_only=False))
    assert ro["execute_sql"].annotations.read_only_hint is True  # type: ignore[attr-defined]
    assert rw["execute_sql"].annotations.read_only_hint is False  # type: ignore[attr-defined]


# --- descriptions and schemas ----------------------------------------------------------


async def test_every_tool_has_a_description() -> None:
    tools = await tools_by_name(make_settings(read_only=False))
    for name, tool in tools.items():
        assert tool.description, name  # type: ignore[attr-defined]


async def test_descriptions_stay_short_to_bound_per_request_token_cost() -> None:
    """Tool descriptions are re-sent on every request an agent makes.

    With 27 tools, a paragraph each would add thousands of tokens to every call, so the
    detail lives in the JSON-schema field docs and the server instructions instead.
    """
    tools = await tools_by_name(make_settings(read_only=False))
    for name, tool in tools.items():
        assert len(tool.description) < 400, f"{name} description is too long"  # type: ignore[attr-defined]


async def test_overlapping_tools_point_at_each_other() -> None:
    """read_table / query_table / execute_sql overlap by design (the spec names all
    three), so each description must say when to prefer a sibling — near-synonym tools
    are the main way an agent picks the wrong one."""
    tools = await tools_by_name(make_settings(read_only=False))
    assert "query_table" in tools["read_table"].description  # type: ignore[attr-defined]
    assert "read_table" in tools["execute_sql"].description  # type: ignore[attr-defined]
    assert "execute_sql" in tools["query_table"].description  # type: ignore[attr-defined]
    assert "explain_query" in tools["analyze_query"].description  # type: ignore[attr-defined]


async def test_every_tool_has_an_object_input_schema() -> None:
    tools = await tools_by_name(make_settings(read_only=False))
    for name, tool in tools.items():
        schema = tool.input_schema  # type: ignore[attr-defined]
        assert schema["type"] == "object", name
        # The injected Context parameter must never be exposed as a tool argument.
        assert "ctx" not in schema.get("properties", {}), name


async def test_required_arguments_are_declared_required() -> None:
    tools = await tools_by_name(make_settings(read_only=False))
    assert set(tools["describe_table"].input_schema["required"]) == {"schema", "table"}  # type: ignore[attr-defined]
    assert "sql" in tools["execute_sql"].input_schema["required"]  # type: ignore[attr-defined]


async def test_argument_descriptions_are_present_for_agent_guidance() -> None:
    tools = await tools_by_name(make_settings(read_only=False))
    properties = tools["query_table"].input_schema["properties"]  # type: ignore[attr-defined]
    assert properties["schema"]["description"]
    assert properties["table"]["description"]


# --- server instructions ---------------------------------------------------------------


def test_instructions_describe_the_read_only_posture() -> None:
    text = server_instructions(make_settings(read_only=True))
    assert "read-only" in text
    assert "Do not attempt writes" in text


def test_instructions_describe_the_write_posture_and_prefer_structured_tools() -> None:
    text = server_instructions(make_settings(read_only=False))
    assert "Writes are enabled" in text
    assert "insert_rows" in text


def test_instructions_state_the_effective_limits() -> None:
    """The limits are properties of the deployment, so they belong in the one-off
    instructions rather than duplicated into every tool description."""
    text = server_instructions(make_settings(max_result_rows=250, statement_timeout_ms=9_000))
    assert "250" in text
    assert "9000" in text


def test_instructions_name_the_allowed_schemas_when_restricted() -> None:
    text = server_instructions(make_settings(allowed_schemas="shop,reporting"))
    assert "shop" in text
    assert "reporting" in text


def test_instructions_explain_the_error_contract() -> None:
    text = server_instructions(make_settings())
    assert "error" in text
    assert "query_timeout" in text
