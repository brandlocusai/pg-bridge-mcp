"""Data access, result limiting, query analysis and CRUD, against a real server.

The result-limiting tests here matter more than they look: the fixture's
``big_numbers`` table has 5,000 rows, so a limit of 10 proves the cursor is actually
bounding the transfer rather than fetching everything and slicing afterwards.
"""

from __future__ import annotations

import pytest

from app.config.settings import enabled_capabilities
from app.context import ToolDeps
from app.db.pool import Database
from app.exceptions import (
    FeatureDisabledError,
    IdentifierError,
    PostgresMCPError,
    ReadOnlyViolationError,
)
from app.tools import crud as crud_tools
from app.tools import query as query_tools
from app.tools.query import ColumnFilter
from tests.integration.conftest import make_db_settings

pytestmark = pytest.mark.integration


def deps_for(database_url: str, schema: str, **overrides: object) -> ToolDeps:
    settings = make_db_settings(database_url, allowed_schemas=schema, **overrides)
    return ToolDeps.from_settings(settings, enabled_capabilities(settings))


@pytest.fixture
def deps(database_url: str, pg_schema: str) -> ToolDeps:
    return deps_for(database_url, pg_schema)


@pytest.fixture
def write_deps(database_url: str, pg_schema: str) -> ToolDeps:
    return deps_for(database_url, pg_schema, read_only=False)


# --- execute_sql -----------------------------------------------------------------------


async def test_select_returns_columns_rows_and_types(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await query_tools.execute_sql_impl(
        read_only_db,
        deps,
        sql=f'SELECT id, email, credit FROM "{pg_schema}".customers ORDER BY id',
    )
    assert [c["name"] for c in result["columns"]] == ["id", "email", "credit"]
    # Real PostgreSQL type names, read off the prepared statement's description.
    assert [c["type"] for c in result["columns"]] == ["int8", "text", "numeric"]
    assert result["row_count"] == 3
    assert result["truncated"] is False
    # numeric arrives as a string, so no precision is lost.
    assert result["rows"][0][2] == "10.00"


async def test_aggregate_and_join_queries_work(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """The reason execute_sql exists: read_table and query_table cannot express this."""
    result = await query_tools.execute_sql_impl(
        read_only_db,
        deps,
        sql=f"""
            SELECT c.email, count(o.id) AS orders, sum(o.grand_total) AS total
            FROM "{pg_schema}".customers c
            JOIN "{pg_schema}".orders o ON o.customer_id = c.id
            GROUP BY c.email
            ORDER BY total DESC
        """,
    )
    assert result["row_count"] == 3
    assert [c["name"] for c in result["columns"]] == ["email", "orders", "total"]


async def test_duplicate_column_names_are_both_returned(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """A dict-per-row would silently drop one, and the agent would never know."""
    result = await query_tools.execute_sql_impl(
        read_only_db,
        deps,
        sql=f'SELECT c.id, o.id FROM "{pg_schema}".customers c '
        f'JOIN "{pg_schema}".orders o ON o.customer_id = c.id LIMIT 1',
    )
    assert [c["name"] for c in result["columns"]] == ["id", "id"]
    assert len(result["rows"][0]) == 2


async def test_writes_are_refused_on_a_read_only_server(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    with pytest.raises(ReadOnlyViolationError):
        await query_tools.execute_sql_impl(
            read_only_db,
            deps,
            sql=f'INSERT INTO "{pg_schema}".customers (email, full_name) VALUES (\'a@b.c\', \'A\')',
        )


async def test_postgres_type_round_trips(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """The serializer against real PostgreSQL output rather than hand-built values."""
    result = await query_tools.execute_sql_impl(
        read_only_db,
        deps,
        sql=f"""
            SELECT metadata, tags, created_at, credit, country
            FROM "{pg_schema}".customers ORDER BY id LIMIT 1
        """,
    )
    metadata, tags, created_at, credit, country = result["rows"][0]

    assert metadata == {"tier": "gold"}  # jsonb decoded to an object, not a string
    assert tags == ["vip"]  # text[] to a list
    assert isinstance(created_at, str) and "T" in created_at  # ISO-8601
    assert credit == "10.00"  # numeric as a string
    assert country == "GB"


async def test_null_and_special_float_values_survive(
    read_only_db: Database, deps: ToolDeps
) -> None:
    """``json.dumps`` emits bare NaN/Infinity, which is invalid JSON. PostgreSQL float8
    genuinely returns these, so they must be normalised to null."""
    result = await query_tools.execute_sql_impl(
        read_only_db,
        deps,
        sql="SELECT NULL::int AS a, 'NaN'::float8 AS b, 'Infinity'::float8 AS c",
    )
    assert result["rows"][0] == [None, None, None]


# --- result limiting -------------------------------------------------------------------


async def test_results_are_truncated_at_the_configured_limit(
    database_url: str, pg_schema: str
) -> None:
    """5,000 rows available, 10 allowed. The cursor bounds the transfer; it does not
    fetch everything and slice."""
    deps = deps_for(database_url, pg_schema, max_result_rows=10)
    settings = make_db_settings(database_url, allowed_schemas=pg_schema, max_result_rows=10)
    db = await Database.create(settings)
    try:
        result = await query_tools.execute_sql_impl(
            db, deps, sql=f'SELECT id FROM "{pg_schema}".big_numbers ORDER BY id'
        )
    finally:
        await db.close(timeout=5)

    assert result["row_count"] == 10
    assert result["truncated"] is True
    assert result["returned_rows"] == 10
    assert result["total_rows"] == "unknown"
    assert result["notes"]


async def test_a_result_at_exactly_the_limit_is_not_falsely_truncated(
    database_url: str, pg_schema: str
) -> None:
    """The +1 over-fetch has to distinguish "exactly the limit" from "more available"."""
    deps = deps_for(database_url, pg_schema, max_result_rows=3)
    settings = make_db_settings(database_url, allowed_schemas=pg_schema, max_result_rows=3)
    db = await Database.create(settings)
    try:
        result = await query_tools.execute_sql_impl(
            db, deps, sql=f'SELECT id FROM "{pg_schema}".customers ORDER BY id'
        )
    finally:
        await db.close(timeout=5)

    assert result["row_count"] == 3
    assert result["truncated"] is False


async def test_caller_limit_cannot_exceed_the_server_cap(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """A limit argument may lower the cap, never raise it — otherwise the cap is
    advisory and an agent can opt out of it."""
    result = await query_tools.execute_sql_impl(
        read_only_db,
        deps,
        sql=f'SELECT id FROM "{pg_schema}".big_numbers ORDER BY id',
        limit=999_999,
    )
    assert result["row_count"] <= deps.settings.max_result_rows


# --- read_table and query_table --------------------------------------------------------


async def test_read_table_pages_stably(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    first = await query_tools.read_rows_impl(
        read_only_db, deps, schema=pg_schema, table="big_numbers",
        columns=["id"], order_by="id", limit=5,
    )
    second = await query_tools.read_rows_impl(
        read_only_db, deps, schema=pg_schema, table="big_numbers",
        columns=["id"], order_by="id", limit=5, offset=5,
    )
    assert [r[0] for r in first["rows"]] == [1, 2, 3, 4, 5]
    assert [r[0] for r in second["rows"]] == [6, 7, 8, 9, 10]
    assert second["offset"] == 5


async def test_read_table_descending(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await query_tools.read_rows_impl(
        read_only_db, deps, schema=pg_schema, table="big_numbers",
        columns=["id"], order_by="id", order_direction="DESC", limit=3,
    )
    assert [r[0] for r in result["rows"]] == [5000, 4999, 4998]


@pytest.mark.parametrize(
    ("operator", "value", "expected_count"),
    [
        ("eq", "paid", 1),
        ("ne", "paid", 3),
        ("in", ["paid", "shipped"], 2),
    ],
)
async def test_query_table_filters(
    read_only_db: Database,
    deps: ToolDeps,
    pg_schema: str,
    operator: str,
    value: object,
    expected_count: int,
) -> None:
    result = await query_tools.read_rows_impl(
        read_only_db,
        deps,
        schema=pg_schema,
        table="orders",
        filters=[ColumnFilter(column="status", operator=operator, value=value)],  # type: ignore[arg-type]
    )
    assert result["row_count"] == expected_count


async def test_query_table_numeric_and_null_filters(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    greater = await query_tools.read_rows_impl(
        read_only_db, deps, schema=pg_schema, table="orders",
        filters=[ColumnFilter(column="total", operator="gt", value=50)],
    )
    assert greater["row_count"] == 2

    # All four fixture orders have a null shipped_at: the trigger that sets it fires
    # BEFORE UPDATE, and the fixture inserts the 'shipped' row directly.
    unshipped = await query_tools.read_rows_impl(
        read_only_db, deps, schema=pg_schema, table="orders",
        filters=[ColumnFilter(column="shipped_at", operator="is_null")],
    )
    assert unshipped["row_count"] == 4


async def test_filter_values_are_bound_parameters_not_sql(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """A hostile filter value must be compared as data, never parsed as SQL."""
    result = await query_tools.read_rows_impl(
        read_only_db,
        deps,
        schema=pg_schema,
        table="customers",
        filters=[
            ColumnFilter(column="email", operator="eq", value="' OR 1=1 --")
        ],
    )
    assert result["row_count"] == 0  # matched literally, so nothing


async def test_unknown_column_is_refused_before_any_sql_runs(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    with pytest.raises(IdentifierError, match="do not exist"):
        await query_tools.read_rows_impl(
            read_only_db, deps, schema=pg_schema, table="customers",
            filters=[ColumnFilter(column="no_such_column", operator="eq", value=1)],
        )


async def test_count_rows_is_exact_and_filterable(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    total = await query_tools.count_rows_impl(
        read_only_db, deps, schema=pg_schema, table="big_numbers"
    )
    assert total["count"] == 5_000
    assert total["exact"] is True

    filtered = await query_tools.count_rows_impl(
        read_only_db, deps, schema=pg_schema, table="orders",
        filters=[ColumnFilter(column="status", operator="eq", value="paid")],
    )
    assert filtered["count"] == 1
    assert filtered["filtered"] is True


# --- query analysis --------------------------------------------------------------------


async def test_explain_query_does_not_execute(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    result = await query_tools.explain_impl(
        read_only_db, deps, sql=f'SELECT * FROM "{pg_schema}".orders WHERE customer_id = 1',
        analyze=False,
    )
    assert result["analyzed"] is False
    assert result["nodes"]
    assert result["total_cost"] is not None
    # No timings, because nothing ran.
    assert "actual_rows" not in result["nodes"][0]
    assert result["observations"]


async def test_explain_surfaces_a_sequential_scan_on_a_large_table(
    read_only_db: Database, deps: ToolDeps, pg_schema: str
) -> None:
    """The plan summary has to be actionable, not just a flattened tree."""
    result = await query_tools.explain_impl(
        read_only_db, deps,
        sql=f'SELECT * FROM "{pg_schema}".big_numbers WHERE label = \'row-99\'',
        analyze=False,
    )
    node_types = [n.get("node_type") for n in result["nodes"]]
    assert "Seq Scan" in node_types
    assert any("index" in note.lower() for note in result["observations"])


async def test_analyze_query_is_disabled_by_default(
    read_only_db: Database, deps: ToolDeps
) -> None:
    """EXPLAIN ANALYZE runs the query and bypasses every row limit, because the rows are
    consumed inside PostgreSQL. It costs exactly as much as running the query."""
    with pytest.raises(FeatureDisabledError, match="ENABLE_DANGEROUS_TOOLS"):
        await query_tools.explain_impl(read_only_db, deps, sql="SELECT 1", analyze=True)


async def test_analyze_query_reports_actual_rows_when_enabled(
    database_url: str, read_only_db: Database, pg_schema: str
) -> None:
    deps = deps_for(database_url, pg_schema, enable_dangerous_tools=True)
    result = await query_tools.explain_impl(
        read_only_db, deps, sql=f'SELECT * FROM "{pg_schema}".orders', analyze=True
    )
    assert result["analyzed"] is True
    assert result["execution_time_ms"] is not None
    assert "actual_rows" in result["nodes"][0]


async def test_explain_refuses_a_write_statement(
    database_url: str, read_only_db: Database, pg_schema: str
) -> None:
    """Refused by the policy layer, and refused again by PostgreSQL if it got through:
    EXPLAIN ANALYZE of a write inside a read-only transaction is rejected by the server.
    """
    deps = deps_for(database_url, pg_schema, enable_dangerous_tools=True)
    with pytest.raises(PostgresMCPError):
        await query_tools.explain_impl(
            read_only_db,
            deps,
            sql=f'DELETE FROM "{pg_schema}".orders',
            analyze=True,
        )


# --- CRUD ------------------------------------------------------------------------------


async def test_insert_rows_with_returning(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    result = await crud_tools.insert_rows_impl(
        writable_db,
        write_deps,
        schema=pg_schema,
        table="customers",
        rows=[
            {"email": "one@example.com", "full_name": "One"},
            {"email": "two@example.com", "full_name": "Two"},
        ],
        returning=["id", "email"],
    )
    assert result["affected_rows"] == 2
    assert len(result["rows"]) == 2


async def test_insert_requires_a_consistent_column_set(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    """A multi-row insert with differing columns would need either several statements
    (no longer atomic) or per-row default resolution. The error says what to do instead.
    """
    with pytest.raises(IdentifierError, match="different column set"):
        await crud_tools.insert_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="customers",
            rows=[{"email": "a@b.c", "full_name": "A"}, {"email": "d@e.f"}],
        )


async def test_insert_on_conflict_do_nothing(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    result = await crud_tools.insert_rows_impl(
        writable_db, write_deps, schema=pg_schema, table="customers",
        rows=[{"email": "ada@example.com", "full_name": "Duplicate"}],
        on_conflict_do_nothing=True,
    )
    assert result["affected_rows"] == 0


async def test_update_requires_a_filter_or_explicit_all_rows(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    """A model that omits a WHERE clause by accident must not rewrite the whole table."""
    with pytest.raises(IdentifierError, match="refusing to update every row"):
        await crud_tools.update_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="customers",
            values={"country": "ZZ"},
        )

    # The destructive intent has to be stated explicitly.
    result = await crud_tools.update_rows_impl(
        writable_db, write_deps, schema=pg_schema, table="customers",
        values={"country": "ZZ"}, all_rows=True,
    )
    assert result["affected_rows"] == 3


async def test_update_with_filter_and_returning(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    """The SET values and the WHERE values share one parameter list, so the placeholder
    renumbering in ``_build_where_offset`` has to be right."""
    result = await crud_tools.update_rows_impl(
        writable_db,
        write_deps,
        schema=pg_schema,
        table="customers",
        values={"country": "FR", "credit": 99},
        filters=[ColumnFilter(column="email", operator="eq", value="ada@example.com")],
        returning=["id", "country", "credit"],
    )
    assert result["affected_rows"] == 1
    assert result["rows"][0][1] == "FR"
    assert result["rows"][0][2] == "99.00"


async def test_delete_requires_a_filter_or_explicit_all_rows(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    with pytest.raises(IdentifierError, match="refusing to delete every row"):
        await crud_tools.delete_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="order_items"
        )

    result = await crud_tools.delete_rows_impl(
        writable_db, write_deps, schema=pg_schema, table="order_items", all_rows=True
    )
    assert result["affected_rows"] == 4


async def test_delete_with_filter(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    result = await crud_tools.delete_rows_impl(
        writable_db, write_deps, schema=pg_schema, table="orders",
        filters=[ColumnFilter(column="status", operator="eq", value="cancelled")],
        returning=["id"],
    )
    assert result["affected_rows"] == 1


async def test_foreign_key_cascade_is_observable(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    """ON DELETE CASCADE is why delete_rows' description tells an agent to check
    list_foreign_keys first."""
    await crud_tools.delete_rows_impl(
        writable_db, write_deps, schema=pg_schema, table="customers",
        filters=[ColumnFilter(column="email", operator="eq", value="ada@example.com")],
    )
    remaining = await query_tools.count_rows_impl(
        writable_db, write_deps, schema=pg_schema, table="orders"
    )
    # Ada had two orders; both cascade away with her.
    assert remaining["count"] == 2


async def test_constraint_violations_raise_the_mapped_error(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    import asyncpg

    with pytest.raises(asyncpg.CheckViolationError):
        await crud_tools.insert_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="orders",
            rows=[{"customer_id": 1, "total": -10}],
        )

    with pytest.raises(asyncpg.ForeignKeyViolationError):
        await crud_tools.insert_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="orders",
            rows=[{"customer_id": 999_999, "total": 10}],
        )

    with pytest.raises(asyncpg.UniqueViolationError):
        await crud_tools.insert_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="customers",
            rows=[{"email": "ada@example.com", "full_name": "Dup"}],
        )


async def test_batch_insert_is_atomic(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    """One statement, one transaction: a failing row must leave none of them behind."""
    import asyncpg

    with pytest.raises(asyncpg.UniqueViolationError):
        await crud_tools.insert_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="customers",
            rows=[
                {"email": "fresh@example.com", "full_name": "Fresh"},
                {"email": "ada@example.com", "full_name": "Clashes"},
            ],
        )

    count = await query_tools.count_rows_impl(
        writable_db, write_deps, schema=pg_schema, table="customers",
        filters=[ColumnFilter(column="email", operator="eq", value="fresh@example.com")],
    )
    assert count["count"] == 0


async def test_per_call_row_cap_on_inserts(
    writable_db: Database, write_deps: ToolDeps, pg_schema: str
) -> None:
    rows = [{"email": f"bulk{i}@example.com", "full_name": "Bulk"} for i in range(2_000)]
    with pytest.raises(IdentifierError, match="per-call maximum"):
        await crud_tools.insert_rows_impl(
            writable_db, write_deps, schema=pg_schema, table="customers", rows=rows
        )
