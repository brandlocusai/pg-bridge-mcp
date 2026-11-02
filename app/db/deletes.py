"""DELETE with a backup, in batches, or as a dry run (L3).

The plain ``delete_rows`` path is one ``DELETE ... WHERE`` and is unchanged. This module
handles the three options that turn a deletion into a plan:

* ``backup`` - copy the rows, and every row an ON DELETE CASCADE will take with them, into
  the managed backup schema, in the same transaction as the delete;
* ``batch_size`` - delete in batches of N rows, one transaction each, until done or until
  the call's time budget is spent, so a 13,700-row cleanup is one or two calls rather than
  dozens and no single transaction holds locks on all of it;
* ``dry_run`` - do all of it, then roll back and report.

Each batch first locks the rows it will delete (``SELECT ctid ... FOR UPDATE``), then
copies and deletes exactly those rows by ``ctid``. The lock is what makes the copy and the
delete agree: a locked row cannot be changed or moved by another session, so the backup
holds precisely what was deleted.

Batches are not atomic with each other: a call that stops early (time budget, max_batches)
has committed the batches it finished, says so, and can be repeated to continue.
"""

from __future__ import annotations

import time
from typing import Any

from app.db import backups
from app.db.backups import BackupSet, Guard, Relation
from app.db.effects import write_effects
from app.db.pool import Database
from app.db.results import build_result, parse_command_tag
from app.sql.identifiers import column_list


async def delete_rows(
    db: Database,
    *,
    source: Relation,
    where_sql: str,
    params: list[Any],
    guard: Guard,
    backup: bool,
    backup_schema: str,
    created_by: str | None,
    description: dict[str, Any],
    batch_size: int | None,
    max_batches: int | None,
    dry_run: bool,
    statement_timeout_ms: int | None,
    client_timeout: float,
    budget_seconds: float,
    returning: list[str] | None,
    max_rows: int,
    max_bytes: int,
    max_cell_chars: int,
) -> dict[str, Any]:
    deadline = time.monotonic() + budget_seconds
    # A dry run is one transaction over every matching row: batching it would report
    # the first batch only.
    limit = None if dry_run else batch_size
    backup_set: BackupSet | None = None
    effects: dict[str, Any] = {}
    not_backed_up: list[dict[str, Any]] = []
    total = 0
    batches = 0
    complete = False
    returned: dict[str, Any] = {}

    while True:
        async with db.write_transaction(
            statement_timeout_ms=statement_timeout_ms, rollback=dry_run
        ) as conn:
            if batches == 0:
                effects = await write_effects(conn, event="delete", relation=source.qualified)
                if backup:
                    backup_set, not_backed_up = await _prepare_backup(
                        conn,
                        source,
                        schema=backup_schema,
                        created_by=created_by,
                        description=description,
                        dry_run=dry_run,
                    )

            ctids = await _lock_rows(
                conn, source, where_sql, params, limit=limit, call_timeout=client_timeout
            )
            deleted = 0
            if ctids:
                if backup_set is not None:
                    await backups.copy_rows(
                        conn,
                        backup_schema,
                        backup_set,
                        ctids=ctids,
                        guard=guard,
                        call_timeout=client_timeout,
                    )
                    for table in backup_set.tables:
                        await backups.record_rows(conn, backup_schema, table)
                sql = f"DELETE FROM {source.qualified} WHERE ctid = ANY($1::tid[])"
                if returning and limit is None:
                    sql += f" RETURNING {column_list(returning)}"
                guard(sql)
                prepared = await conn.prepare(sql, timeout=client_timeout)
                records = await prepared.fetch(ctids, timeout=client_timeout)
                deleted = parse_command_tag(prepared.get_statusmsg()) or 0
                if returning and limit is None:
                    attributes = prepared.get_attributes()
                    returned = build_result(
                        [(a.name, a.type.name) for a in attributes],
                        records,
                        max_rows=max_rows,
                        max_bytes=max_bytes,
                        max_cell_chars=max_cell_chars,
                        over_fetched=len(records) > max_rows,
                    ).to_dict()
        batches += 1
        total += deleted

        if limit is None or len(ctids) < limit:
            complete = True
            break
        if max_batches is not None and batches >= max_batches:
            break
        if time.monotonic() >= deadline:
            break

    result: dict[str, Any] = {
        "schema": source.schema,
        "table": source.table,
        "affected_rows": total,
        "dry_run": dry_run,
        "committed": not dry_run,
        "batches": batches,
        "complete": complete,
        **effects,
    }
    if returned:
        result.update({k: returned[k] for k in ("columns", "rows", "truncated") if k in returned})
    if backup_set is not None:
        summary = backup_set.to_dict()
        if dry_run:
            summary["note"] = (
                "Dry run: these backup tables were created and rolled back with the rest. "
                "Committing creates new ones with new names."
            )
        else:
            summary["restore"] = f"restore_backup(name='{backup_set.name}')"
        result["backup"] = summary
    if not_backed_up:
        result["not_backed_up"] = not_backed_up
    if not complete:
        result["next"] = (
            f"Stopped after {batches} batch(es); the rows deleted so far are committed"
            + (" and backed up" if backup_set else "")
            + ". Call again with the same arguments to continue"
            + (" (each call takes a new backup)." if backup_set else ".")
        )
    return result


async def _prepare_backup(
    conn: Any,
    source: Relation,
    *,
    schema: str,
    created_by: str | None,
    description: dict[str, Any],
    dry_run: bool,
) -> tuple[BackupSet, list[dict[str, Any]]]:
    edges, not_backed_up = await backups.cascade_tree(conn, source)
    roles = await backups.ensure_backup_schema(conn, schema)
    backup_set = BackupSet(schema=schema)
    root = await backups.create_backup_table(
        conn,
        schema,
        source=source,
        roles=roles,
        origin="delete_rows",
        created_by=created_by,
        description={**description, "dry_run": dry_run},
    )
    backup_set.tables.append(root)
    for edge in edges:
        table = await backups.create_backup_table(
            conn,
            schema,
            source=edge.child,
            roles=roles,
            origin="delete_rows",
            created_by=created_by,
            description={"cascade_from": str(edge.parent), "constraint": edge.constraint},
            parent=root.name,
            depth=edge.depth,
        )
        table.edge = edge
        backup_set.tables.append(table)
    return backup_set, not_backed_up


async def _lock_rows(
    conn: Any,
    source: Relation,
    where_sql: str,
    params: list[Any],
    *,
    limit: int | None,
    call_timeout: float,
) -> list[Any]:
    """Lock and return the ctids of the rows this batch will delete."""
    inner = f"SELECT ctid FROM {source.qualified}"
    args = list(params)
    if where_sql:
        inner += f" WHERE {where_sql}"
    if limit is not None:
        args.append(limit)
        inner += f" LIMIT ${len(args)}"
    inner += " FOR UPDATE"
    ctids = await conn.fetchval(
        f"SELECT pg_catalog.array_agg(ctid) FROM ({inner}) AS doomed", *args, timeout=call_timeout
    )
    return list(ctids or [])
