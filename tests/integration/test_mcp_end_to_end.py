"""The whole stack, through a real MCP client, against a real database.

Everything a deployed client goes through is exercised here: HTTP, bearer auth,
transport security, the JSON-RPC handshake, ``tools/list``, ``tools/call``, and the
error path — running over ``httpx2.ASGITransport`` so no port is bound.

This is the test that would have caught the two SDK traps this codebase works around: the
localhost-only DNS-rebinding default (HTTP 421 behind any reverse proxy) and the
lifespan/session-manager wiring.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
import pytest
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

from app.config.settings import Settings
from app.mcpsrv.server import build_app
from tests.conftest import TEST_SECRET
from tests.integration.conftest import make_db_settings

pytestmark = pytest.mark.integration

# Deliberately not localhost: the SDK's default transport security would answer 421.
PUBLIC_HOST = "mcp.example.com"
BASE_URL = f"https://{PUBLIC_HOST}"


@asynccontextmanager
async def mcp_client(settings: Settings, *, secret: str = TEST_SECRET) -> AsyncIterator[Client]:
    """A connected MCP client talking to the real assembled app."""
    app = build_app(settings)
    async with app.router.lifespan_context(app), httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        base_url=BASE_URL,
        headers={"Authorization": f"Bearer {secret}"},
    ) as http:
        transport = streamable_http_client(f"{BASE_URL}/mcp", http_client=http)
        async with Client(transport) as client:
            yield client


def result_text(result: Any) -> str:
    return " ".join(getattr(block, "text", str(block)) for block in (result.content or []))


def result_json(result: Any) -> dict[str, Any]:
    """Parse a tool result payload.

    A failed call arrives as ``Error executing tool <name>: {json}`` — the SDK prefixes
    the message it preserves from our ``ToolError`` — so the JSON is taken from the first
    brace onward.
    """
    text = result_text(result)
    start = text.index("{")
    return json.loads(text[start:])  # type: ignore[no-any-return]


@pytest.fixture
def read_only_settings(database_url: str, pg_schema: str) -> Settings:
    return make_db_settings(database_url, allowed_schemas=pg_schema, read_only=True)


@pytest.fixture
def writable_settings(database_url: str, pg_schema: str) -> Settings:
    return make_db_settings(database_url, allowed_schemas=pg_schema, read_only=False)


# --- handshake -------------------------------------------------------------------------


async def test_initialize_and_list_tools(read_only_settings: Settings) -> None:
    async with mcp_client(read_only_settings) as client:
        assert client.server_info.name == "postgres-mcp"
        assert client.server_info.version

        tools = await client.list_tools()
        names = {tool.name for tool in tools.tools}
        assert len(names) == 24
        assert "execute_sql" in names
        assert "insert_rows" not in names  # read-only server


async def test_server_instructions_reach_the_client(read_only_settings: Settings) -> None:
    """Sent once at initialize, which is why the deployment's limits live there rather
    than being repeated in all 24 tool descriptions."""
    async with mcp_client(read_only_settings) as client:
        assert client.instructions
        assert "read-only" in client.instructions
        assert "list_schemas" in client.instructions


async def test_writable_server_advertises_the_write_tools(
    writable_settings: Settings,
) -> None:
    async with mcp_client(writable_settings) as client:
        names = {tool.name for tool in (await client.list_tools()).tools}
        assert len(names) == 32
        assert {"insert_rows", "update_rows", "delete_rows"} <= names
        assert {
            "execute_transaction",
            "backup_rows",
            "backup_query",
            "list_backups",
            "restore_backup",
        } <= names


# --- the agent's discovery workflow ----------------------------------------------------


async def test_the_documented_discovery_workflow(
    read_only_settings: Settings, pg_schema: str
) -> None:
    """The §32 workflow, start to finish: find the schema, find the tables, understand
    one, then query it."""
    async with mcp_client(read_only_settings) as client:
        schemas = result_json(await client.call_tool("list_schemas", {}))
        assert [s["schema"] for s in schemas["schemas"]] == [pg_schema]

        tables = result_json(await client.call_tool("list_tables", {"schema": pg_schema}))
        assert "orders" in {t["name"] for t in tables["tables"]}

        described = result_json(
            await client.call_tool("describe_table", {"schema": pg_schema, "table": "orders"})
        )
        assert described["primary_key"] == ["id"]
        assert any(fk["references_table"] == "customers" for fk in described["foreign_keys"])

        enums = result_json(
            await client.call_tool("list_enum_types", {"schema": pg_schema})
        )
        assert "paid" in enums["enum_types"][0]["values"]

        answer = result_json(
            await client.call_tool(
                "execute_sql",
                {
                    "sql": f"""
                        SELECT c.email, sum(o.grand_total) AS lifetime_value
                        FROM "{pg_schema}".customers c
                        JOIN "{pg_schema}".orders o ON o.customer_id = c.id
                        WHERE o.status = 'paid'
                        GROUP BY c.email
                        ORDER BY lifetime_value DESC
                        LIMIT 10
                    """
                },
            )
        )
        assert answer["row_count"] == 1
        assert answer["rows"][0][0] == "ada@example.com"


async def test_structured_read_path_needs_no_sql(
    read_only_settings: Settings, pg_schema: str
) -> None:
    async with mcp_client(read_only_settings) as client:
        rows = result_json(
            await client.call_tool(
                "query_table",
                {
                    "schema": pg_schema,
                    "table": "orders",
                    "filters": [{"column": "status", "operator": "eq", "value": "paid"}],
                    "columns": ["id", "total"],
                },
            )
        )
        assert rows["row_count"] == 1


# --- errors reach the client usefully ---------------------------------------------------


@pytest.mark.parametrize(
    ("sql", "expected_code"),
    [
        ("DROP TABLE customers", "read_only_violation"),
        ("SELECT 1; DROP TABLE customers", "invalid_sql"),
        ("TRUNCATE customers", "dangerous_statement"),
        ("SET default_transaction_read_only = off", "dangerous_statement"),
        ("SELECT pg_terminate_backend(1)", "dangerous_statement"),
        ("COPY customers FROM PROGRAM 'sh'", "dangerous_statement"),
        ("EXPLAIN SELECT 1", "dangerous_statement"),
        ("SELECT * FROM pg_catalog.pg_authid", "schema_not_allowed"),
        ("blah blah blah", "invalid_sql"),
        # Parses as a bare boolean expression (`this`, `is` and `not` are real SQL
        # tokens) rather than failing outright, so it is refused as unanalysable rather
        # than as a parse error. Either way it never reaches the database.
        ("this is not sql", "dangerous_statement"),
    ],
)
async def test_refusals_carry_a_stable_machine_readable_code(
    read_only_settings: Settings, sql: str, expected_code: str
) -> None:
    """Agents branch on the code, so it is part of the tool contract."""
    async with mcp_client(read_only_settings) as client:
        result = await client.call_tool("execute_sql", {"sql": sql})
        assert result.is_error is True
        assert result_json(result)["error"] == expected_code


async def test_database_errors_are_actionable_without_leaking_internals(
    read_only_settings: Settings, pg_schema: str
) -> None:
    async with mcp_client(read_only_settings) as client:
        result = await client.call_tool(
            "execute_sql", {"sql": f'SELECT nosuchcol FROM "{pg_schema}".customers'}
        )
        assert result.is_error is True
        body = result_json(result)
        assert body["error"] == "undefined_column"
        # The database's own message names the typo, which is what the agent needs.
        assert "nosuchcol" in json.dumps(body)
        # But nothing about our internals travels with it.
        text = result_text(result)
        assert "Traceback" not in text
        assert "asyncpg" not in text


async def test_no_error_response_contains_the_connection_string(
    read_only_settings: Settings,
) -> None:
    async with mcp_client(read_only_settings) as client:
        result = await client.call_tool("execute_sql", {"sql": "SELECT * FROM nope"})
        text = result_text(result)
        assert read_only_settings.database_url.get_secret_value() not in text
        assert TEST_SECRET not in text


async def test_invalid_tool_arguments_are_rejected_by_the_schema(
    read_only_settings: Settings,
) -> None:
    """Pydantic validation happens before the tool body runs, so a malformed call never
    reaches the database."""
    async with mcp_client(read_only_settings) as client:
        result = await client.call_tool("describe_table", {"schema": "public"})  # no table
        assert result.is_error is True


async def test_unknown_tool_name_is_an_error(read_only_settings: Settings) -> None:
    async with mcp_client(read_only_settings) as client:
        result = await client.call_tool("no_such_tool", {})
        assert result.is_error is True


# --- limits reach the client ------------------------------------------------------------


async def test_truncation_is_visible_in_the_tool_result(
    database_url: str, pg_schema: str
) -> None:
    """An agent that cannot tell a truncated result from a complete one draws confident
    conclusions from partial data."""
    settings = make_db_settings(
        database_url, allowed_schemas=pg_schema, max_result_rows=7
    )
    async with mcp_client(settings) as client:
        body = result_json(
            await client.call_tool(
                "execute_sql", {"sql": f'SELECT id FROM "{pg_schema}".big_numbers ORDER BY id'}
            )
        )
        assert body["row_count"] == 7
        assert body["truncated"] is True
        assert body["total_rows"] == "unknown"
        assert body["notes"]


async def test_over_length_sql_is_refused(database_url: str, pg_schema: str) -> None:
    settings = make_db_settings(
        database_url, allowed_schemas=pg_schema, max_query_length=200
    )
    async with mcp_client(settings) as client:
        result = await client.call_tool(
            "execute_sql", {"sql": "SELECT " + ", ".join(["1"] * 500)}
        )
        assert result.is_error is True
        assert result_json(result)["error"] == "query_too_long"


# --- write path through the protocol ----------------------------------------------------


async def test_full_write_lifecycle_through_the_protocol(
    writable_settings: Settings, pg_schema: str
) -> None:
    async with mcp_client(writable_settings) as client:
        inserted = result_json(
            await client.call_tool(
                "insert_rows",
                {
                    "schema": pg_schema,
                    "table": "customers",
                    "rows": [{"email": "e2e@example.com", "full_name": "End To End"}],
                    "returning": ["id"],
                },
            )
        )
        assert inserted["affected_rows"] == 1
        new_id = inserted["rows"][0][0]

        updated = result_json(
            await client.call_tool(
                "update_rows",
                {
                    "schema": pg_schema,
                    "table": "customers",
                    "values": {"country": "NZ"},
                    "filters": [{"column": "id", "operator": "eq", "value": new_id}],
                    "returning": ["country"],
                },
            )
        )
        assert updated["rows"][0][0] == "NZ"

        deleted = result_json(
            await client.call_tool(
                "delete_rows",
                {
                    "schema": pg_schema,
                    "table": "customers",
                    "filters": [{"column": "id", "operator": "eq", "value": new_id}],
                },
            )
        )
        assert deleted["affected_rows"] == 1


async def test_unscoped_update_is_refused_through_the_protocol(
    writable_settings: Settings, pg_schema: str
) -> None:
    async with mcp_client(writable_settings) as client:
        result = await client.call_tool(
            "update_rows",
            {"schema": pg_schema, "table": "customers", "values": {"country": "ZZ"}},
        )
        assert result.is_error is True
        assert "all_rows" in result_text(result)


# --- diagnostics ------------------------------------------------------------------------


async def test_diagnostics_are_reachable_and_interpreted(
    read_only_settings: Settings,
) -> None:
    async with mcp_client(read_only_settings) as client:
        health = result_json(await client.call_tool("database_health", {}))
        assert health["status"] in ("healthy", "degraded")
        assert health["findings"]

        connections = result_json(await client.call_tool("connection_stats", {}))
        assert connections["max_connections"] > 0

        info = result_json(await client.call_tool("database_info", {}))
        assert info["server_policy"]["read_only"] is True


async def test_explain_is_reachable_and_analyze_is_gated(
    read_only_settings: Settings, pg_schema: str
) -> None:
    async with mcp_client(read_only_settings) as client:
        plan = result_json(
            await client.call_tool(
                "explain_query", {"sql": f'SELECT * FROM "{pg_schema}".orders'}
            )
        )
        assert plan["analyzed"] is False
        assert plan["nodes"]

        gated = await client.call_tool(
            "analyze_query", {"sql": f'SELECT * FROM "{pg_schema}".orders'}
        )
        assert gated.is_error is True
        assert result_json(gated)["error"] == "feature_disabled"


# --- transport and auth through the real stack -------------------------------------------


async def test_wrong_secret_prevents_the_handshake(read_only_settings: Settings) -> None:
    """Auth is enforced before any MCP machinery, so the session never establishes."""
    with pytest.raises(Exception):  # noqa: B017 - transport-specific failure
        async with mcp_client(read_only_settings, secret="wrong-secret-000000000000000000"):
            pass


async def test_health_endpoints_work_alongside_the_mcp_endpoint(
    read_only_settings: Settings,
) -> None:
    app = build_app(read_only_settings)
    async with app.router.lifespan_context(app), httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url=BASE_URL
    ) as http:
        live = await http.get("/health")
        ready = await http.get("/health/ready")

    assert live.status_code == 200
    assert live.json()["status"] == "healthy"

    assert ready.status_code == 200
    body = ready.json()
    assert body["status"] == "ready"
    # The read-only guard was proven against this database at startup.
    assert body["read_only_guard_verified"] is True
    assert "read" in body["pools"]


# --- safe writes, over the wire ---------------------------------------------------------


async def test_execute_transaction_dry_run_and_failure_over_the_wire(
    writable_settings: Settings, pg_schema: str
) -> None:
    """The structured dry-run result and the failed-statement error both survive the SDK's
    wire format, which is what an agent actually branches on."""
    s = pg_schema
    async with mcp_client(writable_settings) as client:
        preview = await client.call_tool(
            "execute_transaction",
            {
                "statements": [f"DELETE FROM {s}.order_items", f"DELETE FROM {s}.orders"],
                "dry_run": True,
            },
        )
        body = result_json(preview)
        assert body["dry_run"] is True and body["committed"] is False
        assert [st["affected_rows"] for st in body["statements"]] == [4, 4]

        failed = await client.call_tool(
            "execute_transaction",
            {"statements": [f"DELETE FROM {s}.order_items", f"TRUNCATE {s}.orders"]},
        )
        assert failed.is_error
        error = result_json(failed)
        assert error["error"] == "dangerous_statement"
        assert error["failed_statement"] == 2
        assert error["retryable"] is False

        count = await client.call_tool("count_rows", {"schema": s, "table": "order_items"})
        assert result_json(count)["count"] == 4  # nothing ran
