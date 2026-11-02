"""The audit log must record what actually happened to a tool call.

Before this, every refusal and failure was recorded as ``status = 'success'`` with no
error code, and ``rows_returned`` was empty on all but one of 1,114 production rows: the
SDK turns a ToolError into a result with ``isError`` before middleware sees it, and the
row count sits under ``structuredContent``. The production session's ``REVOKE``, its
``CREATE TABLE backup.…`` and three ``ALTER … ENABLE ROW LEVEL SECURITY`` refusals were
all logged as successes.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from mcp.client.client import Client

from app.lifecycle import AppState
from app.mcpsrv.middleware import tool_outcome
from app.mcpsrv.server import create_mcp_server
from tests.conftest import make_settings

pytestmark = pytest.mark.unit


def _error(code: str) -> dict[str, Any]:
    body = json.dumps({"error": code, "message": "m", "retryable": False})
    return {
        "content": [{"type": "text", "text": f"Error executing tool execute_sql: {body}"}],
        "isError": True,
    }


def test_a_success_records_its_row_count() -> None:
    """The wire shape of a real execute_sql result."""
    result = {
        "content": [{"type": "text", "text": "{...}"}],
        "isError": False,
        "structuredContent": {"columns": [], "rows": [[1], [2]], "row_count": 2},
    }
    assert tool_outcome(result) == ("success", None, 2)


def test_a_write_records_affected_rows() -> None:
    result = {"isError": False, "structuredContent": {"affected_rows": 13_700}}
    assert tool_outcome(result) == ("success", None, 13_700)


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("dangerous_statement", "policy_violation"),
        ("read_only_violation", "policy_violation"),
        ("schema_not_allowed", "policy_violation"),
        ("invalid_sql", "policy_violation"),
        ("query_timeout", "timeout"),
        ("lock_timeout", "timeout"),
        ("protocol_error", "error"),
        ("connection_failure", "error"),
        ("undefined_table", "error"),
    ],
)
def test_failures_record_their_status_and_code(code: str, status: str) -> None:
    assert tool_outcome(_error(code)) == (status, code, None)


def test_an_error_without_our_json_still_counts_as_an_error() -> None:
    result = {"content": [{"type": "text", "text": "Unknown tool"}], "isError": True}
    assert tool_outcome(result) == ("error", "tool_error", None)


class _Recorder:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    async def start(self) -> None:
        return None

    async def close(self, timeout: float = 0) -> None:  # noqa: ASYNC109
        return None

    def record(self, **event: Any) -> None:
        self.events.append(event)


async def test_a_refusal_reaches_the_audit_log_as_a_policy_violation() -> None:
    """Through the real middleware chain; the refusal happens before any database use."""
    recorder = _Recorder()
    mcp = create_mcp_server(
        make_settings(read_only=True), AppState(), db_factory=object, audit_logger=recorder  # type: ignore[arg-type]
    )
    async with Client(mcp) as client:
        await client.call_tool(
            "execute_sql", {"sql": "revoke all on schema backup from public, anon"}
        )

    assert len(recorder.events) == 1
    event = recorder.events[0]
    assert event["status"] == "policy_violation"
    assert event["error_code"] == "dangerous_statement"
    assert event["sql_fingerprint"].startswith("revoke all")
