"""Result serialization and the output budget.

Every case here is a way the naive path breaks. Note that these run with plain tuples and
no database: the results layer accepts ``(columns, rows)`` rather than
``list[asyncpg.Record]`` precisely because ``Record`` cannot be constructed from Python,
so typing against it would make this whole file integration-only.
"""

from __future__ import annotations

import datetime as dt
import decimal
import ipaddress
import json
import math
import uuid

import pytest

from app.db.results import build_result, coerce_value, parse_command_tag

pytestmark = pytest.mark.unit

LIMITS = {"max_rows": 10, "max_bytes": 1_000_000, "max_cell_chars": 100}


def cell(value: object, **overrides: object) -> object:
    kwargs = {**LIMITS, **overrides}
    result = build_result(
        [("v", "unknown")],
        [(value,)],
        max_rows=int(kwargs["max_rows"]),
        max_bytes=int(kwargs["max_bytes"]),
        max_cell_chars=int(kwargs["max_cell_chars"]),
    )
    return result.rows[0][0]


# --- JSON safety -----------------------------------------------------------------------


def test_result_is_always_json_serializable() -> None:
    """The whole point: whatever comes out of PostgreSQL, ``json.dumps`` must accept it."""
    values = [
        None,
        True,
        42,
        3.14,
        decimal.Decimal("1.50"),
        "text",
        b"bytes",
        uuid.uuid4(),
        dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
        dt.date(2026, 1, 1),
        dt.time(12, 30),
        dt.timedelta(days=1, hours=2),
        [1, 2, 3],
        {"nested": {"deep": [1]}},
        ipaddress.IPv4Address("10.0.0.1"),
        float("nan"),
        float("inf"),
    ]
    result = build_result([(f"c{i}", "unknown") for i in range(len(values))], [tuple(values)], **LIMITS)  # type: ignore[arg-type]
    # allow_nan=False is what a strict JSON parser on the client side enforces.
    json.dumps(result.to_dict(), allow_nan=False)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_nan_and_infinity_become_null(value: float) -> None:
    """``json.dumps`` emits bare ``NaN``/``Infinity``, which is invalid JSON and produces
    a client-side parse error rather than a readable result. PostgreSQL ``float8``
    genuinely returns these, so they must be normalised."""
    assert cell(value) is None
    assert math.isnan(value) or math.isinf(value)  # the input really was one of these


def test_decimal_becomes_a_string_never_a_float() -> None:
    """``numeric(38,10)`` does not survive float64, and silently losing precision on
    monetary data is the worst available failure mode."""
    assert cell(decimal.Decimal("1.50")) == "1.50"
    assert cell(decimal.Decimal("0.1")) == "0.1"
    big = decimal.Decimal("12345678901234567890.123456789")
    assert cell(big) == "12345678901234567890.123456789"


def test_decimal_nan_becomes_null() -> None:
    assert cell(decimal.Decimal("NaN")) is None


def test_bytes_become_base64_with_the_original_size() -> None:
    out = cell(b"hello")
    assert isinstance(out, dict)
    assert out["encoding"] == "base64"
    assert out["total_bytes"] == 5


def test_large_bytes_are_truncated_but_report_the_true_size() -> None:
    out = cell(b"x" * 10_000, max_cell_chars=64)
    assert isinstance(out, dict)
    assert out["truncated"] is True
    assert out["total_bytes"] == 10_000
    assert len(out["data"]) <= 64


def test_temporal_values_are_iso_formatted() -> None:
    assert cell(dt.datetime(2026, 3, 4, 5, 6, 7, tzinfo=dt.UTC)) == "2026-03-04T05:06:07+00:00"
    assert cell(dt.date(2026, 3, 4)) == "2026-03-04"


def test_interval_reports_both_seconds_and_iso_duration() -> None:
    out = cell(dt.timedelta(days=1, hours=2, minutes=3))
    assert isinstance(out, dict)
    assert out["seconds"] == 93_780.0
    assert out["iso"].startswith("P1D")


def test_nested_containers_are_coerced_recursively() -> None:
    out = cell([decimal.Decimal("1.5"), [uuid.UUID(int=0)]])
    assert out == ["1.5", ["00000000-0000-0000-0000-000000000000"]]


def test_range_like_objects_are_expanded() -> None:
    """asyncpg ``Range`` is duck-typed rather than imported, so this layer stays pure."""

    class FakeRange:
        lower, upper, lower_inc, upper_inc, isempty = 1, 10, True, False, False

    out = cell(FakeRange())
    assert isinstance(out, dict)
    assert out["lower"] == 1
    assert out["upper"] == 10


def test_long_strings_are_truncated_with_a_marker() -> None:
    out = cell("y" * 500, max_cell_chars=50)
    assert isinstance(out, str)
    assert len(out) <= 50
    assert out.endswith("...[truncated]")


# --- column and row shape --------------------------------------------------------------


def test_rows_are_arrays_so_duplicate_column_names_survive() -> None:
    """``SELECT a.id, b.id`` produces two columns called ``id``.

    A dict-per-row would silently drop one of them, and the agent would never know a
    column was missing.
    """
    result = build_result([("id", "int4"), ("id", "int4")], [(1, 2)], **LIMITS)
    assert [c.name for c in result.columns] == ["id", "id"]
    assert result.rows == [[1, 2]]


def test_column_types_are_reported() -> None:
    result = build_result([("total", "numeric")], [(decimal.Decimal("1"),)], **LIMITS)
    assert result.to_dict()["columns"] == [{"name": "total", "type": "numeric"}]


def test_empty_result_still_reports_its_columns() -> None:
    result = build_result([("id", "int4")], [], **LIMITS)
    assert result.row_count == 0
    assert result.truncated is False
    assert result.to_dict()["columns"] == [{"name": "id", "type": "int4"}]


# --- row limiting ----------------------------------------------------------------------


def test_result_within_the_limit_is_not_marked_truncated() -> None:
    result = build_result([("id", "int4")], [(i,) for i in range(5)], **{**LIMITS, "max_rows": 10})
    assert result.row_count == 5
    assert result.truncated is False


def test_exceeding_the_row_limit_truncates_and_says_so() -> None:
    result = build_result(
        [("id", "int4")], [(i,) for i in range(50)], **{**LIMITS, "max_rows": 10}
    )
    assert result.row_count == 10
    assert result.truncated is True
    payload = result.to_dict()
    assert payload["returned_rows"] == 10
    assert payload["total_rows"] == "unknown"
    assert payload["notes"]


def test_over_fetch_flag_detects_truncation_at_exactly_the_limit() -> None:
    """Fetching ``limit + 1`` rows is how truncation is detected without a COUNT(*).

    Getting exactly ``limit`` rows back is ambiguous on its own — it could be the whole
    result — so the caller reports whether it managed to read one more.
    """
    rows = [(i,) for i in range(10)]
    exact = build_result([("id", "int4")], rows, **{**LIMITS, "max_rows": 10}, over_fetched=False)
    assert exact.truncated is False

    more = build_result([("id", "int4")], rows, **{**LIMITS, "max_rows": 10}, over_fetched=True)
    assert more.truncated is True


# --- byte budget -----------------------------------------------------------------------


def test_byte_budget_stops_a_wide_result_before_the_row_limit() -> None:
    """Row count is the wrong unit on its own: a single row can be a gigabyte.

    ``max_request_body_size`` protects our input; this is what protects our output.
    """
    wide = [("x" * 5_000,) for _ in range(100)]
    result = build_result(
        [("payload", "text")],
        wide,
        max_rows=100,
        max_bytes=20_000,
        max_cell_chars=10_000,
    )
    assert result.truncated is True
    assert result.row_count < 100
    assert "byte budget" in (result.truncation_reason or "")


def test_a_single_oversized_row_is_still_returned() -> None:
    """Returning zero rows for one wide row would read as "no data" to the model, which
    is a worse failure than returning one oversized row."""
    result = build_result(
        [("payload", "text")],
        [("z" * 100_000,)],
        max_rows=10,
        max_bytes=1_000,
        max_cell_chars=200_000,
    )
    assert result.row_count == 1


# --- command tags ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tag", "expected"),
    [
        ("INSERT 0 3", 3),
        ("UPDATE 5", 5),
        ("DELETE 2", 2),
        ("SELECT 1", 1),
        ("INSERT 0 0", 0),
        ("CREATE TABLE", None),
        ("", None),
        ("   ", None),
    ],
)
def test_command_tag_parsing(tag: str, expected: int | None) -> None:
    """PostgreSQL reports affected rows only in the command tag when there is no
    RETURNING clause."""
    assert parse_command_tag(tag) == expected


# --- coerce_value directly -------------------------------------------------------------


def test_bool_is_not_treated_as_an_int() -> None:
    """``isinstance(True, int)`` is true in Python, so booleans need handling first or
    they would serialize as 1/0 and lose their type."""
    assert coerce_value(True, max_chars=10) is True
    assert coerce_value(False, max_chars=10) is False


def test_unknown_types_fall_back_to_a_truncated_string() -> None:
    class Odd:
        def __str__(self) -> str:
            return "q" * 500

    out = coerce_value(Odd(), max_chars=50)
    assert isinstance(out, str)
    assert len(out) <= 50
