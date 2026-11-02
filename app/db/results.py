"""Result serialization and the output budget (L3).

An AI agent will ask for far more data than it can use, and the failure is asymmetric:
too little data costs a follow-up call, too much either exhausts the container's memory
or floods the model's context. So output is bounded three ways — rows, total bytes, and
per-cell size — and every truncation is reported in the payload rather than silently
applied.

Two interface decisions that matter:

* The public entry point takes ``(columns, rows)`` with rows as plain sequences, **never**
  ``list[asyncpg.Record]``. ``Record`` cannot be constructed from Python, so typing
  against it would make this entire module testable only against a live database. With
  plain tuples, every type-coercion rule below is a fast unit test.
* Rows are emitted as **arrays, not objects**. ``SELECT a.id, b.id`` produces two columns
  named ``id``; a dict would silently drop one.
"""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import ipaddress
import math
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

# Rough per-value overhead when estimating serialized size, covering JSON quoting,
# separators and key names. The budget only needs to be approximately right — it exists
# to stop a 1 GB payload, not to predict the exact byte count.
_VALUE_OVERHEAD_BYTES = 8

_TRUNCATION_SUFFIX = "...[truncated]"


@dataclass
class ColumnInfo:
    name: str
    type: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "type": self.type}


@dataclass
class QueryResult:
    """A bounded, JSON-safe, LLM-readable result set."""

    columns: list[ColumnInfo] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    truncation_reason: str | None = None
    limit: int | None = None
    affected_rows: int | None = None
    notes: list[str] = field(default_factory=list)
    api_exposure: list[dict[str, Any]] = field(default_factory=list)
    """What the server did or warns about because a relation is served by an HTTP API."""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "columns": [c.to_dict() for c in self.columns],
            "rows": self.rows,
            "row_count": self.row_count,
            "truncated": self.truncated,
        }
        if self.limit is not None:
            payload["limit"] = self.limit
        if self.affected_rows is not None:
            payload["affected_rows"] = self.affected_rows
        if self.truncated:
            # Deliberately explicit: an agent that cannot tell a complete result from a
            # truncated one will draw confident conclusions from partial data.
            payload["returned_rows"] = self.row_count
            payload["total_rows"] = "unknown"
            payload["truncation_reason"] = self.truncation_reason
        if self.notes:
            payload["notes"] = self.notes
        if self.api_exposure:
            payload["api_exposure"] = self.api_exposure
        return payload


def build_result(
    columns: Sequence[tuple[str, str]],
    rows: Sequence[Sequence[Any]],
    *,
    max_rows: int,
    max_bytes: int,
    max_cell_chars: int,
    over_fetched: bool = False,
) -> QueryResult:
    """Coerce and bound a result set.

    Args:
        columns: ``(name, postgres_type)`` pairs, in select order.
        rows: One sequence per row, aligned to ``columns``.
        max_rows: Row cap. Callers fetch ``max_rows + 1`` and pass ``over_fetched=True``
            when they got that many, which detects truncation without a ``COUNT(*)``.
        max_bytes: Approximate cap on total serialized size.
        max_cell_chars: Per-cell cap; longer values are truncated with a marker.
        over_fetched: Whether the caller retrieved more rows than ``max_rows``.
    """
    result = QueryResult(
        columns=[ColumnInfo(name=name, type=type_name) for name, type_name in columns],
        limit=max_rows,
    )

    budget = max_bytes
    emitted: list[list[Any]] = []

    for index, row in enumerate(rows):
        if index >= max_rows:
            result.truncated = True
            result.truncation_reason = f"row limit of {max_rows} reached"
            break

        coerced = [coerce_value(value, max_chars=max_cell_chars) for value in row]
        row_size = _estimate_size(coerced)

        # Always emit at least one row, even if it alone blows the budget: returning an
        # empty result for a single wide row would look like "no data" to the model,
        # which is a worse failure than returning one oversized row.
        if row_size > budget and emitted:
            result.truncated = True
            result.truncation_reason = (
                f"result byte budget of {max_bytes} bytes reached after {len(emitted)} rows"
            )
            break

        emitted.append(coerced)
        budget -= row_size

    else:
        # Loop completed without hitting a cap; the +1 over-fetch is the only remaining
        # signal that more rows exist.
        if over_fetched and len(emitted) >= max_rows:
            result.truncated = True
            result.truncation_reason = f"row limit of {max_rows} reached"

    result.rows = emitted
    result.row_count = len(emitted)

    if result.truncated:
        result.notes.append(
            "More rows match than were returned. Narrow the query with a WHERE clause, "
            "page with LIMIT/OFFSET, or use count_rows to get the total."
        )

    return result


def coerce_value(value: Any, *, max_chars: int) -> Any:
    """Convert a PostgreSQL value into something ``json.dumps`` will accept.

    Every branch here exists because of a specific way the naive path breaks.
    """
    if value is None or isinstance(value, bool):
        return value

    if isinstance(value, int):
        return value

    if isinstance(value, float):
        # json.dumps emits bare NaN/Infinity, which is invalid JSON and produces a
        # client-side parse error rather than a readable result. PostgreSQL float8
        # genuinely returns these, so map them to null and say so.
        if math.isnan(value) or math.isinf(value):
            return None
        return value

    if isinstance(value, decimal.Decimal):
        # A string, never a float: numeric(38,10) does not survive float64, and silently
        # losing precision on monetary data is the worst possible failure mode here.
        if value.is_nan() or value.is_infinite():
            return None
        return str(value)

    if isinstance(value, str):
        return _truncate(value, max_chars)

    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        encoded = base64.b64encode(raw).decode("ascii")
        if len(encoded) > max_chars:
            return {
                "encoding": "base64",
                "truncated": True,
                "total_bytes": len(raw),
                "data": encoded[:max_chars],
            }
        return {"encoding": "base64", "total_bytes": len(raw), "data": encoded}

    if isinstance(value, uuid.UUID):
        return str(value)

    if isinstance(value, dt.datetime):
        return value.isoformat()
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, dt.time):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        return {"seconds": value.total_seconds(), "iso": _iso_duration(value)}

    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return str(value)
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return str(value)

    if isinstance(value, (list, tuple)):
        return [coerce_value(item, max_chars=max_chars) for item in value]

    if isinstance(value, dict):
        return {str(k): coerce_value(v, max_chars=max_chars) for k, v in value.items()}

    if isinstance(value, (set, frozenset)):
        return [coerce_value(item, max_chars=max_chars) for item in sorted(value, key=repr)]

    # asyncpg Range, composite records, and any extension type we did not anticipate.
    # A duck-typed check keeps this module free of an asyncpg import so it stays pure.
    if hasattr(value, "lower") and hasattr(value, "upper") and hasattr(value, "isempty"):
        return {
            "lower": coerce_value(value.lower, max_chars=max_chars),
            "upper": coerce_value(value.upper, max_chars=max_chars),
            "lower_inc": getattr(value, "lower_inc", None),
            "upper_inc": getattr(value, "upper_inc", None),
            "empty": getattr(value, "isempty", None),
        }

    return _truncate(str(value), max_chars)


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    keep = max(0, max_chars - len(_TRUNCATION_SUFFIX))
    return text[:keep] + _TRUNCATION_SUFFIX


def _estimate_size(row: Sequence[Any]) -> int:
    total = 2  # the enclosing brackets
    for value in row:
        total += _VALUE_OVERHEAD_BYTES
        if value is None or isinstance(value, bool):
            total += 5
        elif isinstance(value, (int, float)):
            total += 20
        elif isinstance(value, str):
            total += len(value)
        elif isinstance(value, (list, dict)):
            total += _estimate_nested(value)
        else:
            total += 32
    return total


def _estimate_nested(value: Any, depth: int = 0) -> int:
    if depth > 8:
        return 32
    if isinstance(value, str):
        return len(value) + 2
    if isinstance(value, dict):
        return sum(
            len(str(k)) + _estimate_nested(v, depth + 1) + 4 for k, v in value.items()
        ) + 2
    if isinstance(value, (list, tuple)):
        return sum(_estimate_nested(v, depth + 1) + 1 for v in value) + 2
    return 20


def _iso_duration(delta: dt.timedelta) -> str:
    total = int(delta.total_seconds())
    sign = "-" if total < 0 else ""
    total = abs(total)
    days, rem = divmod(total, 86_400)
    hours, rem = divmod(rem, 3_600)
    minutes, seconds = divmod(rem, 60)
    date_part = f"{days}D" if days else ""
    show_seconds = bool(seconds) or not (days or hours or minutes)
    time_part = "".join(
        (
            f"{hours}H" if hours else "",
            f"{minutes}M" if minutes else "",
            f"{seconds}S" if show_seconds else "",
        )
    )
    return f"{sign}P{date_part}" + (f"T{time_part}" if time_part else "")


def parse_command_tag(tag: str) -> int | None:
    """Extract the affected-row count from a PostgreSQL command tag.

    Tags look like ``INSERT 0 3``, ``UPDATE 5``, ``DELETE 2``, or ``CREATE TABLE``.
    Returns ``None`` when the tag carries no count, which is not an error.
    """
    parts = tag.strip().split()
    if not parts:
        return None
    for part in reversed(parts):
        if part.isdigit():
            return int(part)
    return None
