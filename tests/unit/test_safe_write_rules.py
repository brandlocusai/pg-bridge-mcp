"""The rules behind the safe-write tools that need no database.

Timeout ceilings, what errors and the audit log say about multi-statement calls, the
reserved backup schema, and the SQL the backup module generates.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from typing import Any

import asyncpg
import pytest

from app.config.settings import Capability
from app.context import Principal, ToolDeps, current_principal
from app.db import backups
from app.db.backups import CascadeEdge, Relation, RestoreStep
from app.db.exposure import _pgrst_schemas
from app.exceptions import PostgresMCPError, SqlPolicyError, StatementFailed
from app.mcpsrv.errors import ErrorTranslator
from app.mcpsrv.middleware import _extract_sql_fingerprint, audit_details
from app.observability.audit import AuditEvent, PlatformAuditLogger
from app.observability.redact import Redactor
from app.sql.policy import SqlPolicy, validate_statement
from tests.conftest import make_settings

pytestmark = pytest.mark.unit


def _deps(**settings: Any) -> ToolDeps:
    return ToolDeps.from_settings(make_settings(**settings), frozenset({Capability.READ}))


@contextmanager
def acting_as(principal: Principal) -> Iterator[None]:
    token = current_principal.set(principal)
    try:
        yield
    finally:
        current_principal.reset(token)


# --- per-call statement timeout ---------------------------------------------------------


def test_without_a_maximum_a_call_may_shorten_but_not_extend_the_timeout() -> None:
    deps = _deps(statement_timeout_ms=15_000)
    assert deps.write_timeout_ms(None) is None
    assert deps.write_timeout_ms(500) == 500
    assert deps.write_timeout_ms(15_000) == 15_000
    with pytest.raises(PostgresMCPError) as excinfo:
        deps.write_timeout_ms(15_001)
    assert excinfo.value.code == "invalid_argument"


def test_the_administrators_maximum_is_the_ceiling() -> None:
    deps = _deps(statement_timeout_ms=15_000, max_statement_timeout_ms=120_000)
    assert deps.write_timeout_ms(120_000) == 120_000
    with pytest.raises(PostgresMCPError):
        deps.write_timeout_ms(120_001)


def test_a_connections_maximum_applies_to_its_tokens() -> None:
    deps = _deps(max_statement_timeout_ms=300_000)
    principal = Principal(
        kind="developer_token", statement_timeout_ms=15_000, max_statement_timeout_ms=60_000
    )
    with acting_as(principal):
        assert deps.max_statement_timeout_ms == 60_000
        with pytest.raises(PostgresMCPError):
            deps.write_timeout_ms(61_000)


def test_a_blank_maximum_from_the_environment_means_unset() -> None:
    """.env.example ships `MAX_STATEMENT_TIMEOUT_MS=`; copying it must not stop startup."""
    assert make_settings(max_statement_timeout_ms="").max_statement_timeout_ms is None


def test_a_maximum_below_the_default_is_rejected_at_startup() -> None:
    with pytest.raises(ValueError, match="MAX_STATEMENT_TIMEOUT_MS"):
        make_settings(statement_timeout_ms=15_000, max_statement_timeout_ms=1_000)


@pytest.mark.parametrize("name", ["public", "Backups", "pg_backups", "back-ups", "x" * 64, ""])
def test_the_backup_schema_must_be_a_plain_schema_of_its_own(name: str) -> None:
    with pytest.raises(ValueError):
        make_settings(managed_backup_schema=name)


# --- the reserved backup schema ---------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM mcp_backups.backup_registry",
        "DELETE FROM mcp_backups.backup_registry",
        "DROP TABLE mcp_backups.orders_20261102_000000_abcdef",
        "DROP SCHEMA mcp_backups CASCADE",
        "CREATE TABLE public.leak AS SELECT * FROM mcp_backups.orders_x",
    ],
)
def test_agent_sql_cannot_reach_the_backup_schema_even_with_no_allow_list(sql: str) -> None:
    policy = SqlPolicy.from_settings(
        make_settings(read_only=False, allow_ddl=True, enable_dangerous_tools=True)
    )
    assert policy.allowed_schemas == ()
    with pytest.raises(PostgresMCPError) as excinfo:
        validate_statement(sql, policy)
    assert excinfo.value.code == "schema_not_allowed"


def test_platform_policies_reserve_the_backup_schema_too() -> None:
    with acting_as(Principal(kind="developer_token", read_only=False)):
        policy = _deps(managed_backup_schema="vault_copies").policy
    assert policy.reserved_schemas == ("vault_copies",)


# --- errors and the audit log for multi-statement calls ----------------------------------


def test_a_failed_statement_is_named_and_the_rollback_stated() -> None:
    translator = ErrorTranslator(Redactor(()))
    error = translator.to_tool_error(
        StatementFailed(3, SqlPolicyError("GRANT is never permitted")), tool="execute_transaction"
    )
    body = json.loads(str(error))
    assert body == {
        "error": "dangerous_statement",
        "message": "GRANT is never permitted",
        "retryable": False,
        "failed_statement": 3,
        "rolled_back": True,
    }


def test_transaction_results_are_audited_per_statement() -> None:
    result = {
        "isError": False,
        "structuredContent": {
            "dry_run": True,
            "committed": False,
            "affected_rows": 13_702,
            "statements": [
                {"index": 1, "statement": "delete", "target": "public.alerts",
                 "affected_rows": 13_700, "triggers": [{"name": "x"}]},
                {"index": 2, "statement": "delete", "target": "public.notifications",
                 "affected_rows": 2},
            ],
        },
    }
    assert audit_details(result) == {
        "dry_run": True,
        "committed": False,
        "statements": [
            {"index": 1, "statement": "delete", "target": "public.alerts", "affected_rows": 13_700},
            {"index": 2, "statement": "delete", "target": "public.notifications",
             "affected_rows": 2},
        ],
    }


def test_a_backed_up_delete_records_the_backup_name() -> None:
    result = {
        "structuredContent": {
            "affected_rows": 2,
            "dry_run": False,
            "committed": True,
            "batches": 1,
            "complete": True,
            "backup": {"name": "alerts_20261102_130000_a1b2c3", "rows": 46_000},
        }
    }
    details = audit_details(result)
    assert details is not None
    assert details["backup"] == "alerts_20261102_130000_a1b2c3"
    assert details["backup_rows"] == 46_000
    assert details["committed"] is True


def test_a_failed_transaction_audits_the_failing_statement() -> None:
    body = json.dumps({"error": "constraint_violation", "failed_statement": 2})
    result = {"isError": True, "content": [{"type": "text", "text": f"Error: {body}"}]}
    assert audit_details(result) == {"failed_statement": 2, "rolled_back": True}


def test_reads_add_no_audit_details() -> None:
    assert audit_details({"structuredContent": {"rows": [[1]], "row_count": 1}}) is None


@pytest.mark.parametrize(
    ("tool", "arguments", "expected"),
    [
        ("execute_transaction", {"statements": ["DELETE FROM a;", "DELETE FROM b"],
                                 "dry_run": True}, "DRY RUN: DELETE FROM a;\nDELETE FROM b"),
        ("execute_transaction", {"statements": ["DELETE FROM a"]}, "COMMIT: DELETE FROM a"),
        ("delete_rows", {"schema": "public", "table": "alerts", "backup": True,
                         "batch_size": 5000}, "DELETE_ROWS public.alerts (backup, batches of 5000)"),
        ("restore_backup", {"name": "alerts_x", "dry_run": True}, "RESTORE_BACKUP alerts_x (dry run)"),
    ],
)
def test_write_fingerprints_say_whether_anything_was_committed(
    tool: str, arguments: dict[str, Any], expected: str
) -> None:
    assert _extract_sql_fingerprint(tool, {"name": tool, "arguments": arguments}) == expected


class _FakePool:
    """Raises UndefinedColumnError for the first insert that names `details`."""

    def __init__(self) -> None:
        self.statements: list[str] = []

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[_FakePool]:
        yield self

    async def execute(self, sql: str, *_params: Any) -> str:
        self.statements.append(sql)
        if "details" in sql:
            raise asyncpg.UndefinedColumnError('column "details" does not exist')
        return "INSERT 0 1"


async def test_audit_keeps_working_before_the_control_plane_migration() -> None:
    logger = PlatformAuditLogger("postgresql://x:y@platform.invalid/p")
    pool = _FakePool()
    logger._pool = pool  # type: ignore[assignment]
    event = AuditEvent(
        token_id=None, user_id=None, connection_id=None, tool_name="delete_rows",
        sql_fingerprint="DELETE_ROWS public.t (backup)", status="success", duration_ms=5,
        rows_returned=3, error_code=None, client_ip=None, details={"backup": "t_x"},
    )

    await logger._persist_event(event)
    await logger._persist_event(event)

    assert "details" in pool.statements[0]
    assert all("details" not in sql for sql in pool.statements[1:])
    assert len(pool.statements) == 3  # one refused, then two without the column


# --- generated SQL ----------------------------------------------------------------------


def test_pgrst_db_schemas_is_read_from_role_settings() -> None:
    assert _pgrst_schemas(["search_path=x", 'pgrst.db_schemas=public, "api", graphql_public']) == (
        "public",
        "api",
        "graphql_public",
    )
    assert _pgrst_schemas(["search_path=x"]) is None


def test_backup_names_fit_postgres_and_say_what_they_hold() -> None:
    now = datetime(2026, 11, 2, 13, 0, 18, tzinfo=UTC)
    name = backups.backup_name("Notification Settings!", now=now)
    assert name.startswith("notification_settings_20261102_130018_")
    assert len(backups.backup_name("x" * 200, now=now).encode()) <= 63


def test_restore_keeps_identity_values_and_skips_generated_columns() -> None:
    step = RestoreStep("orders_x", Relation("public", "orders"), ("id", "status"), True, 0)
    assert step.sql("mcp_backups", skip_conflicts=True) == (
        'INSERT INTO "public"."orders" ("id", "status") OVERRIDING SYSTEM VALUE '
        'SELECT "id", "status" FROM "mcp_backups"."orders_x" ON CONFLICT DO NOTHING'
    )
    assert "OVERRIDING" not in step.sql("mcp_backups", skip_conflicts=False, for_guard=True)


def test_a_two_level_cascade_selects_grandchildren_through_their_parents() -> None:
    root = Relation("public", "customers")
    orders = Relation("public", "orders")
    items = Relation("public", "order_items")
    to_orders = CascadeEdge(orders, ("customer_id",), root, ("id",), 1, "orders_customer_fk")
    to_items = CascadeEdge(items, ("order_id",), orders, ("id",), 2, "order_items_order_fk")
    predicate = backups._doomed(
        to_items, {orders: to_orders, items: to_items}, alias="c", root=root, level=1
    )
    assert predicate == (
        '(c."order_id") IN (SELECT p1."id" FROM "public"."orders" AS p1 WHERE '
        '(p1."customer_id") IN (SELECT p2."id" FROM "public"."customers" AS p2 WHERE '
        "p2.ctid = ANY($1::tid[])))"
    )
