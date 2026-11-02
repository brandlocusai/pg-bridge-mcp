"""Running a migration: every statement, one transaction, the extended protocol (L3).

The file was split by ``app/sql/migration.py`` and each statement checked against the
floor. Each is sent on its own through ``prepare``/``fetch`` - never ``execute``, whose
simple protocol would run a whole multi-statement string - inside a single transaction on
the write pool, so the migration lands entirely or not at all.

A dry run executes every statement and rolls back: the proof, at proposal time, that the
file applies cleanly to the database as it is, and the report the reviewer reads.
"""

from __future__ import annotations

from typing import Any

from app.db import exposure
from app.db.execute import fetch_bounded
from app.db.pool import Database
from app.db.results import parse_command_tag
from app.exceptions import StatementFailed
from app.sql.migration import MigrationPlan


async def run_migration(
    db: Database,
    plan: MigrationPlan,
    *,
    dry_run: bool,
    statement_timeout_ms: int | None,
    client_timeout: float,
    api_schemas: tuple[str, ...],
) -> dict[str, Any]:
    """Run ``plan``; raise ``StatementFailed`` (everything rolled back) on any error."""
    outcomes: list[dict[str, Any]] = []
    async with db.write_transaction(
        statement_timeout_ms=statement_timeout_ms, rollback=dry_run
    ) as conn:
        for statement in plan.statements:
            try:
                existed = (
                    await exposure.relation_before(conn, statement.parsed)
                    if statement.parsed is not None
                    else None
                )
                prepared = await conn.prepare(statement.sql, timeout=client_timeout)
                if prepared.get_attributes():
                    # A SELECT in a migration (set_config, a check): its rows are not the
                    # point, so at most one is read.
                    await fetch_bounded(prepared, (), 1)
                else:
                    await prepared.fetch(timeout=client_timeout)
                tag = str(prepared.get_statusmsg() or "")
                outcome: dict[str, Any] = {
                    "index": statement.index,
                    "line": statement.line,
                    "statement": statement.summary,
                    "result": tag,
                }
                count = parse_command_tag(tag)
                verb = tag.split()[0] if tag.strip() else ""
                if count is not None and verb in ("INSERT", "UPDATE", "DELETE", "MERGE"):
                    outcome["affected_rows"] = count
                if statement.parsed is not None:
                    notices = await exposure.secure_after_write(
                        db, conn, statement.parsed, configured=api_schemas, existed_before=existed
                    )
                    if notices:
                        outcome["api_exposure"] = notices
            except Exception as exc:
                raise StatementFailed(statement.index, exc) from exc
            outcomes.append(outcome)

    return {
        "dry_run": dry_run,
        "committed": not dry_run,
        "sql_sha256": plan.sha256,
        "statements": outcomes,
    }
