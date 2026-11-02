"""Several statements, all or nothing, with an honest dry run (L3).

The session that prompted this had to delete ~13,700 rows and ~46,000 dependants, with a
backup first, and fell back to a script a person ran by hand: one execute_sql call per
statement cannot be atomic, and there was no way to see the counts before committing.

``run_transaction`` executes every statement in one transaction on the write pool. With
``dry_run`` it executes them all for real - so the counts are real, triggers run, and
constraint violations surface - and then rolls back. The same list can then be committed
unchanged: "preview the counts, then commit the same plan".

Callers pass statements already accepted by the SQL guard; this module never sees SQL it
has not been told is allowed. User SQL goes through ``prepare``/``fetch``/``cursor`` only,
never ``execute``, so the wire protocol refuses a smuggled second statement as well.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import asyncpg

from app.db import exposure
from app.db.effects import write_effects
from app.db.execute import Limits, fetch_bounded
from app.db.pool import Database
from app.db.results import build_result, parse_command_tag
from app.exceptions import StatementFailed
from app.sql.identifiers import relation_name
from app.sql.parse import ParsedStatement, StatementKind

_DML = {
    StatementKind.INSERT: "insert",
    StatementKind.UPDATE: "update",
    StatementKind.DELETE: "delete",
    StatementKind.MERGE: "merge",
}

# Rows pulled per round trip while counting a RETURNING result past its sample.
_COUNT_BATCH = 1_000


@dataclass(frozen=True)
class PlannedStatement:
    index: int
    """1-based, as the agent numbers them."""
    sql: str
    """Exactly what the agent sent; executed as is, after the guard accepted it."""
    parsed: ParsedStatement


async def run_transaction(
    db: Database,
    statements: list[PlannedStatement],
    *,
    dry_run: bool,
    rows_per_statement: int,
    limits: Limits,
    statement_timeout_ms: int | None,
    client_timeout: float,
    api_schemas: tuple[str, ...],
) -> dict[str, Any]:
    """Run ``statements`` in one transaction; roll back if ``dry_run`` or any fails.

    A failure anywhere raises ``StatementFailed`` carrying the statement's index, after
    the whole transaction has been rolled back.
    """
    outcomes: list[dict[str, Any]] = []
    async with db.write_transaction(
        statement_timeout_ms=statement_timeout_ms, rollback=dry_run
    ) as conn:
        for planned in statements:
            try:
                outcomes.append(
                    await _run_one(
                        db,
                        conn,
                        planned,
                        rows=rows_per_statement,
                        limits=limits,
                        client_timeout=client_timeout,
                        api_schemas=api_schemas,
                    )
                )
            except Exception as exc:
                raise StatementFailed(planned.index, exc) from exc

    affected = [o["affected_rows"] for o in outcomes if isinstance(o.get("affected_rows"), int)]
    result: dict[str, Any] = {
        "dry_run": dry_run,
        "committed": not dry_run,
        "statements": outcomes,
        "affected_rows": sum(affected),
    }
    if dry_run:
        result["note"] = (
            "Every statement ran and was then rolled back, so these counts are what "
            "committing the same list would do now. Triggers ran too, inside the "
            "transaction; anything they did outside the database is not rolled back."
        )
    return result


async def _run_one(
    db: Database,
    conn: asyncpg.Connection,
    planned: PlannedStatement,
    *,
    rows: int,
    limits: Limits,
    client_timeout: float,
    api_schemas: tuple[str, ...],
) -> dict[str, Any]:
    parsed = planned.parsed
    outcome: dict[str, Any] = {"index": planned.index, "statement": parsed.kind.value}
    if parsed.target is not None:
        outcome["target"] = str(parsed.target)

    # Read before the statement runs: what it will set off, and whether its CREATE
    # target already existed.
    event = _DML.get(parsed.kind)
    if event is not None and parsed.target is not None:
        outcome.update(
            await write_effects(
                conn,
                event=event,
                relation=relation_name(parsed.target.schema, parsed.target.name),
            )
        )
    existed = await exposure.relation_before(conn, parsed)

    prepared = await conn.prepare(planned.sql, timeout=client_timeout)
    columns = [(a.name, a.type.name) for a in prepared.get_attributes()]

    if not columns:
        await prepared.fetch(timeout=client_timeout)
        count = parse_command_tag(prepared.get_statusmsg())
        if count is not None:
            outcome["affected_rows"] = count
    elif event is not None:
        # DML ... RETURNING: one returned row per affected row, so count them all but
        # keep only the sample. Streamed, so a RETURNING over 50,000 rows does not land
        # in memory.
        sample: list[Any] = []
        count = 0
        async for record in prepared.cursor(prefetch=_COUNT_BATCH, timeout=client_timeout):
            count += 1
            if len(sample) < rows:
                sample.append(record)
        outcome["affected_rows"] = count
        outcome.update(_rows(columns, sample, rows, limits, more=count > len(sample)))
    else:
        fetched = await fetch_bounded(prepared, (), rows + 1)
        outcome["row_count"] = min(len(fetched), rows)
        outcome.update(_rows(columns, fetched, rows, limits, more=len(fetched) > rows))

    notices = await exposure.secure_after_write(
        db, conn, parsed, configured=api_schemas, existed_before=existed
    )
    if notices:
        outcome["api_exposure"] = notices
    return outcome


def _rows(
    columns: list[tuple[str, str]], rows: list[Any], cap: int, limits: Limits, *, more: bool
) -> dict[str, Any]:
    result = build_result(
        columns,
        rows,
        max_rows=cap,
        max_bytes=limits.max_bytes,
        max_cell_chars=limits.max_cell_chars,
        over_fetched=more,
    ).to_dict()
    return {key: result[key] for key in ("columns", "rows", "truncated") if key in result}
