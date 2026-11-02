"""What else a write sets off, read from the catalog before it runs (L3).

Restoring 13,000 rows into a table with an AFTER INSERT trigger that fans out
notifications sends 13,000 notifications. A dry run executes that trigger too - and
rolls its database effects back - so the count alone does not warn anyone. These helpers
name the triggers and foreign-key actions a statement will set off, for dry-run, delete
and restore output.
"""

from __future__ import annotations

from typing import Any

import asyncpg

from app.catalog import writes as catalog_writes


async def write_effects(
    conn: asyncpg.Connection, *, event: str, relation: str
) -> dict[str, Any]:
    """Triggers that will fire on ``relation`` for ``event``, and FK actions for deletes.

    ``event`` is ``insert``, ``update``, ``delete`` or ``merge``; ``relation`` is quoted
    and resolves the way the statement will (see ``relation_name``). Returns only the keys
    that have something to say, so a plain table adds nothing to the response.
    """
    effects: dict[str, Any] = {}
    mask = catalog_writes.EVENT_MASKS.get(event)
    if mask is None:
        return effects

    triggers = await conn.fetch(
        *catalog_writes.args(catalog_writes.firing_triggers(relation=relation, event_mask=mask))
    )
    if triggers:
        effects["triggers"] = [
            {
                "name": t["name"],
                "timing": t["timing"],
                "level": t["level"],
                "events": list(t["events"]),
                "function": t["function"],
            }
            for t in triggers
        ]

    if event in ("delete", "merge"):
        references = await conn.fetch(
            *catalog_writes.args(catalog_writes.cascading_foreign_keys(relation=relation))
        )
        if references:
            effects["foreign_keys"] = [foreign_key_effect(r) for r in references]
    return effects


def foreign_key_effect(row: Any) -> dict[str, Any]:
    """One referencing foreign key, described by what a DELETE here does to its rows."""
    action = row["on_delete"]
    consequence = {
        "CASCADE": "matching rows there are deleted too",
        "SET NULL": "matching rows there have their reference set to NULL",
        "SET DEFAULT": "matching rows there have their reference reset to its default",
        "RESTRICT": "the delete fails if any row there still references a deleted row",
        "NO ACTION": "the delete fails if any row there still references a deleted row",
    }[action]
    return {
        "table": f"{row['child_schema']}.{row['child_table']}",
        "constraint": row["constraint"],
        "columns": list(row["child_columns"]),
        "on_delete": action,
        "effect": consequence,
    }
