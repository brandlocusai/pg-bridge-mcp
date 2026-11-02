"""Managed backups as tools (L5): take, list and restore (see app/db/backups.py).

Backups are a write-side feature: taking one writes to the database, so these are
registered with the write tools and need a writable connection. They do not need the
schema-changes (DDL) switch. The server, not the agent, creates and locks down the backup
schema and tables; agents cannot reach that schema with SQL at all.
"""

from __future__ import annotations

import re
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from app.context import AppContext, ToolDeps
from app.db import backups
from app.db.backups import Relation
from app.db.effects import write_effects
from app.db.execute import client_timeout_for
from app.db.pool import Database
from app.db.results import coerce_value, parse_command_tag
from app.exceptions import InvalidArgumentError
from app.mcpsrv.errors import ErrorTranslator, error_boundary
from app.sql.policy import validate_read_query
from app.tools._shared import (
    check_schema_allowed,
    created_by,
    db_of,
    generated_sql_guard,
    require_columns,
    require_relation,
    require_writable,
    statement_timeout_field,
)
from app.tools.query import ColumnFilter, _build_where

BACKUP_TOOL = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
RESTORE_TOOL = ToolAnnotations(
    read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False
)
LIST_TOOL = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)

_BACKUP_NAME = re.compile(r"[a-z0-9_]{1,63}\Z")


async def backup_rows_impl(
    db: Database,
    deps: ToolDeps,
    *,
    schema: str,
    table: str,
    filters: list[ColumnFilter] | None = None,
    all_rows: bool = False,
    statement_timeout_ms: int | None = None,
) -> dict[str, Any]:
    require_writable(deps)
    filters = filters or []
    if not filters and not all_rows:
        raise InvalidArgumentError(
            "no filters were given. Supply filters to choose the rows, or pass "
            "all_rows=true to back up the whole table on purpose."
        )
    await require_relation(db, schema, table, deps=deps)
    await require_columns(db, schema, table, [f.column for f in filters], what="backup filter")
    where_sql, params = _build_where(filters)

    source = Relation(schema, table)
    backup_schema = deps.settings.managed_backup_schema
    timeout_ms = deps.write_timeout_ms(statement_timeout_ms)
    timeout = client_timeout_for(timeout_ms, db.client_timeout)
    async with db.write_transaction(statement_timeout_ms=timeout_ms) as conn:
        roles = await backups.ensure_backup_schema(conn, backup_schema)
        backup = await backups.create_backup_table(
            conn,
            backup_schema,
            source=source,
            roles=roles,
            origin="backup_rows",
            created_by=created_by(deps),
            description={"filters": [f.model_dump() for f in filters], "all_rows": all_rows},
        )
        await backups.copy_where(
            conn,
            backup_schema,
            backup,
            where_sql=where_sql,
            params=params,
            guard=generated_sql_guard(deps),
            call_timeout=timeout,
        )
        await backups.record_rows(conn, backup_schema, backup)
        restore = await _restore_preview(conn, backup_schema, backup.name)

    return {
        "backup": {
            "name": backup.name,
            "schema": backup_schema,
            "source": str(source),
            "rows": backup.rows,
        },
        **restore,
    }


async def backup_query_impl(
    db: Database,
    deps: ToolDeps,
    *,
    sql: str,
    restore_into_schema: str | None = None,
    restore_into_table: str | None = None,
    label: str | None = None,
    statement_timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Back up the result of a SELECT: for rows a structured filter cannot describe,
    such as dependants selected through a join or subquery."""
    require_writable(deps)
    validate_read_query(sql, deps.policy)
    if (restore_into_schema is None) != (restore_into_table is None):
        raise InvalidArgumentError(
            "give both restore_into_schema and restore_into_table, or neither."
        )
    target: Relation | None = None
    if restore_into_schema is not None and restore_into_table is not None:
        await require_relation(db, restore_into_schema, restore_into_table, deps=deps)
        target = Relation(restore_into_schema, restore_into_table)

    backup_schema = deps.settings.managed_backup_schema
    timeout_ms = deps.write_timeout_ms(statement_timeout_ms)
    async with db.write_transaction(statement_timeout_ms=timeout_ms) as conn:
        roles = await backups.ensure_backup_schema(conn, backup_schema)
        backup = await backups.create_backup_table(
            conn,
            backup_schema,
            source=target,
            roles=roles,
            origin="backup_query",
            created_by=created_by(deps),
            description={"query": sql[:4000]},
            as_query=sql,
            label=label or (target.table if target else "query"),
        )
        restore = await _restore_preview(conn, backup_schema, backup.name) if target else {}

    return {
        "backup": {
            "name": backup.name,
            "schema": backup_schema,
            "rows": backup.rows,
            **({"restores_into": str(target)} if target else {}),
        },
        **restore,
    }


async def list_backups_impl(db: Database, deps: ToolDeps, *, limit: int = 50) -> dict[str, Any]:
    require_writable(deps)
    backup_schema = deps.settings.managed_backup_schema
    async with db.read_transaction() as conn:
        rows = await backups.list_backups(conn, backup_schema, limit)
    entries = [{k: coerce_value(v, max_chars=4_096) for k, v in row.items()} for row in rows]
    return {"schema": backup_schema, "backups": entries, "count": len(entries)}


async def restore_backup_impl(
    db: Database,
    deps: ToolDeps,
    *,
    name: str,
    dry_run: bool = False,
    skip_conflicts: bool = False,
    statement_timeout_ms: int | None = None,
) -> dict[str, Any]:
    """Insert a backup's rows back where they came from, parents before dependants."""
    require_writable(deps)
    if not _BACKUP_NAME.match(name):
        raise InvalidArgumentError(f"{name!r} is not a backup name; see list_backups.")
    backup_schema = deps.settings.managed_backup_schema
    guard = generated_sql_guard(deps)
    timeout_ms = deps.write_timeout_ms(statement_timeout_ms)
    timeout = client_timeout_for(timeout_ms, db.client_timeout)

    restored: list[dict[str, Any]] = []
    async with db.write_transaction(statement_timeout_ms=timeout_ms, rollback=dry_run) as conn:
        entries = await backups.registry_entries(conn, backup_schema, name)
        if not entries:
            raise InvalidArgumentError(f"there is no backup named {name!r}; see list_backups.")
        steps = await backups.plan_restore(conn, backup_schema, entries)
        for step in steps:
            check_schema_allowed(step.target.schema, deps)
        for step in steps:
            effects = await write_effects(conn, event="insert", relation=step.target.qualified)
            guard(step.sql(backup_schema, skip_conflicts=skip_conflicts, for_guard=True))
            status = await backups.run_status(
                conn,
                step.sql(backup_schema, skip_conflicts=skip_conflicts),
                call_timeout=timeout,
            )
            restored.append(
                {
                    "backup": step.backup,
                    "into": str(step.target),
                    "rows": parse_command_tag(status) or 0,
                    **effects,
                }
            )

    result: dict[str, Any] = {
        "name": name,
        "dry_run": dry_run,
        "committed": not dry_run,
        "restored": restored,
        "affected_rows": sum(r["rows"] for r in restored),
    }
    if dry_run:
        result["note"] = (
            "Executed and rolled back. Any triggers listed ran inside the transaction; "
            "committing runs them again for real."
        )
    return result


async def _restore_preview(conn: Any, backup_schema: str, name: str) -> dict[str, Any]:
    """How the backup would be restored, and what restoring it would set off."""
    entries = await backups.registry_entries(conn, backup_schema, name)
    steps = await backups.plan_restore(conn, backup_schema, entries)
    on_restore: list[dict[str, Any]] = []
    for step in steps:
        effects = await write_effects(conn, event="insert", relation=step.target.qualified)
        if effects:
            on_restore.append({"table": str(step.target), **effects})
    preview: dict[str, Any] = {
        "restore": f"restore_backup(name='{name}')",
        "restore_sql": [step.sql(backup_schema, skip_conflicts=False) for step in steps],
    }
    if on_restore:
        preview["on_restore"] = on_restore
    return preview


def register(mcp: MCPServer, deps: ToolDeps, translator: ErrorTranslator) -> None:
    @mcp.tool(
        name="backup_rows",
        description=(
            "Copy rows matching filters into a private, server-managed backup table "
            "(never exposed to API roles). Returns the backup name and how to restore it."
        ),
        annotations=BACKUP_TOOL,
    )
    async def backup_rows(
        ctx: Context[AppContext],
        schema: Annotated[str, Field(description="Schema name, case-sensitive.")],
        table: Annotated[str, Field(description="Table name, case-sensitive.")],
        filters: Annotated[
            list[ColumnFilter] | None,
            Field(default=None, description="Which rows. Combined with AND."),
        ] = None,
        all_rows: Annotated[
            bool, Field(default=False, description="Back up the whole table.")
        ] = False,
        statement_timeout_ms: Annotated[int | None, statement_timeout_field()] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "backup_rows"):
            return await backup_rows_impl(
                db_of(ctx),
                deps,
                schema=schema,
                table=table,
                filters=filters,
                all_rows=all_rows,
                statement_timeout_ms=statement_timeout_ms,
            )

    @mcp.tool(
        name="backup_query",
        description=(
            "Copy the result of a SELECT into a private backup table, for rows filters "
            "cannot describe (e.g. dependants via a subquery). Give restore_into_* to make "
            "it restorable with restore_backup."
        ),
        annotations=BACKUP_TOOL,
    )
    async def backup_query(
        ctx: Context[AppContext],
        sql: Annotated[str, Field(description="One SELECT statement.", min_length=1)],
        restore_into_schema: Annotated[
            str | None, Field(default=None, description="Table the rows belong to: schema.")
        ] = None,
        restore_into_table: Annotated[
            str | None, Field(default=None, description="Table the rows belong to: name.")
        ] = None,
        label: Annotated[
            str | None, Field(default=None, description="Short name prefix for the backup.")
        ] = None,
        statement_timeout_ms: Annotated[int | None, statement_timeout_field()] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "backup_query"):
            return await backup_query_impl(
                db_of(ctx),
                deps,
                sql=sql,
                restore_into_schema=restore_into_schema,
                restore_into_table=restore_into_table,
                label=label,
                statement_timeout_ms=statement_timeout_ms,
            )

    @mcp.tool(
        name="list_backups",
        description="Managed backups, newest first, with row counts and dependants.",
        annotations=LIST_TOOL,
    )
    async def list_backups(
        ctx: Context[AppContext],
        limit: Annotated[int, Field(default=50, ge=1, le=500, description="Most to list.")] = 50,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "list_backups"):
            return await list_backups_impl(db_of(ctx), deps, limit=limit)

    @mcp.tool(
        name="restore_backup",
        description=(
            "Insert a backup's rows back into their tables, dependants after parents, in "
            "one transaction. dry_run=true reports counts and the triggers restoring "
            "would fire (e.g. notification fan-out), then rolls back."
        ),
        annotations=RESTORE_TOOL,
    )
    async def restore_backup(
        ctx: Context[AppContext],
        name: Annotated[str, Field(description="Backup name from list_backups.")],
        dry_run: Annotated[
            bool, Field(default=False, description="Execute, report, then roll back.")
        ] = False,
        skip_conflicts: Annotated[
            bool,
            Field(default=False, description="Skip rows whose key already exists."),
        ] = False,
        statement_timeout_ms: Annotated[int | None, statement_timeout_field()] = None,
    ) -> dict[str, Any]:
        async with error_boundary(translator, "restore_backup"):
            return await restore_backup_impl(
                db_of(ctx),
                deps,
                name=name,
                dry_run=dry_run,
                skip_conflicts=skip_conflicts,
                statement_timeout_ms=statement_timeout_ms,
            )
