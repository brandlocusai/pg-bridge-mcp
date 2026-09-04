"""Every catalog query, against a real server.

Catalog SQL is the one part of this codebase that cannot be meaningfully unit-tested:
the queries are correct or not according to PostgreSQL's actual system catalogs, and a
mock would only assert that we wrote the string we wrote.

The fixture schema (``tests/fixtures/schema.sql``) deliberately contains the features
that break naive introspection — a composite primary key, differing referential actions,
partial and expression indexes, generated and identity columns, an enum, a materialized
view, and a trigger.
"""

from __future__ import annotations

import pytest

from app.context import ToolDeps
from app.db.pool import Database
from app.tools import database as database_tools
from app.tools import diagnostics as diagnostics_tools
from app.tools import schema as schema_tools
from tests.integration.conftest import make_db_settings

pytestmark = pytest.mark.integration


@pytest.fixture
def deps(database_url: str, pg_schema: str) -> ToolDeps:
    """Tool dependencies scoped to this test's private schema.

    ``allowed_schemas`` is set to the test schema, which also exercises the
    ``ALLOWED_SCHEMAS`` filtering on every query below.
    """
    from app.config.settings import enabled_capabilities

    settings = make_db_settings(database_url, allowed_schemas=pg_schema)
    return ToolDeps.from_settings(settings, enabled_capabilities(settings))


# --- schemas, tables, views ------------------------------------------------------------


async def test_list_schemas_respects_the_allow_list(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """ALLOWED_SCHEMAS must filter what is *advertised*, not only what is readable.

    Advertising a table the server would then refuse to read is its own kind of bug.
    """
    result = await schema_tools.list_schemas_impl(read_only_db, deps)
    names = [row["schema"] for row in result["schemas"]]
    assert names == [pg_schema]


async def test_list_tables_reports_sizes_and_estimates(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await schema_tools.list_tables_impl(read_only_db, deps, schema=pg_schema)
    tables = {row["name"]: row for row in result["tables"]}

    assert {"customers", "orders", "order_items", "big_numbers"} <= set(tables)
    # Views must not appear here; they have their own tool.
    assert "customer_order_totals" not in tables

    customers = tables["customers"]
    assert customers["kind"] == "table"
    assert customers["comment"] == "People who can place orders."
    assert customers["total_bytes"] > 0
    assert customers["total_size"]


async def test_list_views_covers_materialized_views_and_flags_the_kind(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """§15 asks for both, and an agent querying one does not care which it is."""
    result = await schema_tools.list_views_impl(read_only_db, deps, schema=pg_schema)
    kinds = {row["name"]: row["kind"] for row in result["views"]}
    assert kinds["customer_order_totals"] == "view"
    assert kinds["order_status_counts"] == "materialized_view"


async def test_view_definitions_are_opt_in(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """View bodies are large and rarely needed to *choose* a view."""
    without = await schema_tools.list_views_impl(read_only_db, deps, schema=pg_schema)
    assert "definition" not in without["views"][0]

    with_defs = await schema_tools.list_views_impl(
        read_only_db, deps, schema=pg_schema, include_definition=True
    )
    assert with_defs["views"][0]["definition"]


# --- columns ---------------------------------------------------------------------------


async def test_list_columns_reports_types_nullability_and_defaults(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await schema_tools.list_columns_impl(
        read_only_db, deps, schema=pg_schema, table="customers"
    )
    columns = {row["name"]: row for row in result["columns"]}

    assert columns["email"]["data_type"] == "text"
    assert columns["email"]["nullable"] is False
    # format_type renders the precision, which is what an agent needs to write a value.
    assert columns["credit"]["data_type"] == "numeric(12,2)"
    assert columns["country"]["default_value"] is not None
    assert columns["id"]["is_identity"] is True
    assert columns["credit"]["comment"] == "Store credit in account currency."


async def test_generated_columns_are_flagged_not_shown_as_defaults(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """An agent must not try to insert into a generated column."""
    result = await schema_tools.list_columns_impl(
        read_only_db, deps, schema=pg_schema, table="orders"
    )
    columns = {row["name"]: row for row in result["columns"]}
    assert columns["grand_total"]["is_generated"] is True
    assert columns["total"]["is_generated"] is False


async def test_columns_are_returned_in_ordinal_position(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await schema_tools.list_columns_impl(
        read_only_db, deps, schema=pg_schema, table="order_items"
    )
    positions = [row["position"] for row in result["columns"]]
    assert positions == sorted(positions)


# --- keys, constraints, indexes --------------------------------------------------------


async def test_composite_primary_key_preserves_column_order(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """``(order_id, line_no)`` and ``(line_no, order_id)`` index differently, so the
    declared order is load-bearing information."""
    result = await schema_tools.describe_table_impl(
        read_only_db, deps, schema=pg_schema, table="order_items"
    )
    assert result["primary_key"] == ["order_id", "line_no"]


async def test_foreign_keys_resolve_both_sides_and_referential_actions(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """ON DELETE CASCADE is what tells an agent a delete will remove other rows."""
    result = await schema_tools.list_foreign_keys_impl(
        read_only_db, deps, schema=pg_schema, table="orders"
    )
    fk = next(row for row in result["foreign_keys"] if row["name"] == "orders_customer_fk")

    assert fk["columns"] == ["customer_id"]
    assert fk["references_table"] == "customers"
    assert fk["references_columns"] == ["id"]
    assert fk["references_schema"] == pg_schema
    assert fk["on_delete"] == "CASCADE"
    assert fk["on_update"] == "RESTRICT"


async def test_constraints_include_every_type_with_definitions(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await schema_tools.list_constraints_impl(
        read_only_db, deps, schema=pg_schema, table="customers"
    )
    by_type: dict[str, list[dict[str, object]]] = {}
    for row in result["constraints"]:
        by_type.setdefault(str(row["type"]), []).append(row)

    assert "primary_key" in by_type
    assert "unique" in by_type
    assert "check" in by_type
    # pg_get_constraintdef output, which is what an agent needs to satisfy the constraint.
    check = next(c for c in by_type["check"] if c["name"] == "customers_credit_non_negative")
    assert "credit" in str(check["definition"])


async def test_partial_and_expression_indexes_are_rendered_correctly(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """These are exactly the cases that cannot be reassembled from catalog columns, which
    is why the queries use ``pg_get_indexdef``."""
    result = await schema_tools.list_indexes_impl(read_only_db, deps, schema=pg_schema)
    indexes = {row["name"]: row for row in result["indexes"]}

    partial = indexes["orders_open_idx"]
    assert partial["predicate"] is not None
    assert "WHERE" in str(partial["definition"])

    expression = indexes["customers_email_lower_idx"]
    assert "lower" in str(expression["definition"]).lower()

    assert indexes["customers_email_key"]["is_unique"] is True
    assert indexes["orders_pkey"]["is_primary"] is True
    assert indexes["orders_customer_idx"]["method"] == "btree"


# --- triggers and functions ------------------------------------------------------------


async def test_user_triggers_are_listed_without_internal_fk_triggers(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """PostgreSQL creates hidden triggers to enforce foreign keys. Including them would
    swamp the real ones and suggest logic that does not exist."""
    result = await schema_tools.list_triggers_impl(read_only_db, deps, schema=pg_schema)
    triggers = {row["name"]: row for row in result["triggers"]}

    assert list(triggers) == ["orders_set_shipped_at"]
    trigger = triggers["orders_set_shipped_at"]
    assert trigger["timing"] == "BEFORE"
    assert trigger["events"] == ["UPDATE"]
    assert trigger["level"] == "ROW"
    assert trigger["enabled"] is True
    assert trigger["function"] == "touch_shipped_at"


async def test_functions_are_listed_with_signatures(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await schema_tools.list_functions_impl(read_only_db, deps, schema=pg_schema)
    functions = {row["name"]: row for row in result["functions"]}
    assert "touch_shipped_at" in functions
    assert functions["touch_shipped_at"]["language"] == "plpgsql"
    assert functions["touch_shipped_at"]["returns"] == "trigger"


# --- describe_table --------------------------------------------------------------------


async def test_describe_table_returns_everything_in_one_call(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """One call rather than six. Round-trips dominate an agent loop, so understanding a
    table should not cost six of them."""
    result = await schema_tools.describe_table_impl(
        read_only_db, deps, schema=pg_schema, table="orders"
    )

    assert result["kind"] == "table"
    assert result["primary_key"] == ["id"]
    assert [c["name"] for c in result["columns"]][:3] == ["id", "customer_id", "status"]
    assert any(fk["references_table"] == "customers" for fk in result["foreign_keys"])
    assert any(idx["name"] == "orders_open_idx" for idx in result["indexes"])
    assert any(c["type"] == "check" for c in result["constraints"])
    assert result["estimated_rows"] is not None


async def test_describe_table_works_on_a_view(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await schema_tools.describe_table_impl(
        read_only_db, deps, schema=pg_schema, table="customer_order_totals"
    )
    assert result["kind"] == "view"
    assert [c["name"] for c in result["columns"]] == [
        "customer_id",
        "email",
        "order_count",
        "lifetime_value",
    ]


async def test_unknown_table_names_the_fix(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """Checked against the catalog first, so the error says "no such table" rather than
    surfacing a syntax or permission error from a half-built statement."""
    from app.exceptions import IdentifierError

    with pytest.raises(IdentifierError, match="does not exist"):
        await schema_tools.describe_table_impl(
            read_only_db, deps, schema=pg_schema, table="no_such_table"
        )


async def test_schema_outside_the_allow_list_is_refused(
    read_only_db: Database, deps: ToolDeps
) -> None:
    from app.exceptions import SchemaNotAllowedError

    with pytest.raises(SchemaNotAllowedError):
        await schema_tools.describe_table_impl(
            read_only_db, deps, schema="public", table="anything"
        )


@pytest.mark.parametrize("system_schema", ["pg_catalog", "information_schema"])
async def test_system_schemas_are_refused_through_the_tools(
    read_only_db: Database, deps: ToolDeps, system_schema: str
) -> None:
    from app.exceptions import SchemaNotAllowedError

    with pytest.raises(SchemaNotAllowedError):
        await schema_tools.list_indexes_impl(read_only_db, deps, schema=system_schema)


# --- database metadata -----------------------------------------------------------------


async def test_database_info_includes_the_servers_own_policy(
    read_only_db: Database, deps: ToolDeps
) -> None:
    """So an agent can see in one call why a write would be refused, rather than
    discovering it by attempting one."""
    info = await database_tools.database_info_impl(read_only_db, deps)

    assert info["database"]
    assert info["size_bytes"] > 0
    policy = info["server_policy"]
    assert policy["read_only"] is True
    assert policy["max_result_rows"] == deps.settings.max_result_rows
    assert "read" in info["pools"]


async def test_postgres_version_is_reported_as_a_comparable_integer(
    read_only_db: Database,
) -> None:
    """Catalog shapes change between major versions, so an agent needs to compare
    numerically rather than parse "18.6 (Debian ...)"."""
    result = await database_tools.postgres_version_impl(read_only_db)
    assert result["server_version_num"] >= 130000
    assert "PostgreSQL" in result["version"]


async def test_extensions_are_listed(read_only_db: Database) -> None:
    result = await database_tools.list_extensions_impl(read_only_db)
    names = [row["name"] for row in result["extensions"]]
    assert "plpgsql" in names


async def test_enum_labels_are_returned_in_declaration_order(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """Agents guess enum labels wrong constantly, and a wrong label is an error rather
    than an empty result — so a wrong guess costs a whole turn."""
    result = await database_tools.list_enum_types_impl(read_only_db, deps, schema=pg_schema)
    enums = {row["name"]: row["values"] for row in result["enum_types"]}
    assert enums["order_status"] == ["pending", "paid", "shipped", "cancelled"]


# --- diagnostics -----------------------------------------------------------------------


async def test_database_health_reports_ratios_and_findings(read_only_db: Database) -> None:
    result = await diagnostics_tools.database_health_impl(read_only_db)
    assert result["status"] in ("healthy", "degraded")
    assert result["findings"]
    assert "uptime_seconds" in result


async def test_connection_stats_includes_both_database_and_mcp_pools(
    read_only_db: Database,
) -> None:
    """Reporting our own pool alongside the database's lets an agent tell "the database
    is busy" from "this MCP server is at its own limit"."""
    result = await diagnostics_tools.connection_stats_impl(read_only_db)
    assert result["max_connections"] > 0
    assert result["total"] >= 1
    assert "read" in result["mcp_server_pools"]


async def test_table_stats_reports_sizes_and_dead_tuples(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await diagnostics_tools.table_stats_impl(read_only_db, deps, schema=pg_schema)
    tables = {row["table"]: row for row in result["tables"]}
    assert "big_numbers" in tables
    assert tables["big_numbers"]["total_bytes"] > 0
    assert tables["big_numbers"]["dead_tuple_percent"] is not None


async def test_index_stats_flags_never_scanned_indexes(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """The actionable finding: a large index nothing reads costs write throughput and
    disk for no benefit."""
    result = await diagnostics_tools.index_stats_impl(read_only_db, deps, schema=pg_schema)
    assert result["indexes"]
    assert result["likely_unused_count"] >= 1
    # And the caveat is stated, because a freshly loaded schema has no scan history.
    assert "cumulative" in result["note"]


async def test_diagnostics_never_flag_primary_keys_as_unused(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """Dropping a primary key index is not a thing to suggest, however few scans it has."""
    result = await diagnostics_tools.index_stats_impl(read_only_db, deps, schema=pg_schema)
    for row in result["indexes"]:
        if row["is_primary"] or row["is_unique"]:
            assert row["likely_unused"] is False, row["index"]
