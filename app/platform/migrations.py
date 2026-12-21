"""Migration proposals and approvals, kept in the platform database (Neon).

The control plane owns the table (``public.mcp_migrations``, created by the dashboard)
and the approval step; this server proposes, claims and records. An approval is bound to
the SHA-256 of the exact text the administrator read: ``claim`` succeeds only for an
approved migration whose stored text still has that hash, and moves it to ``applying`` in
the same statement, so two calls cannot both run it.

On a connection with "Skip admin approval" on, ``propose`` stores the migration already
approved, bound to the hash of its own text, with no reviewer; ``claim`` is unchanged.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

import asyncpg

from app.exceptions import (
    DatabaseUnavailableError,
    FeatureDisabledError,
    InvalidArgumentError,
)
from app.platform.connect import connect_platform
from app.sql.migration import sql_sha256

_TABLE = re.compile(r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*\Z")

AUTO_APPROVAL_NOTE = "Auto-approved: this connection skips admin review."

# The control plane's DDL (brandlocus-web/scripts/init-db.sql) adds foreign keys to
# database_connections and neon_auth.user; this is the same shape without them, for tests
# and for a platform database the dashboard has not set up yet.
TABLE_DDL = """
CREATE TABLE IF NOT EXISTS {table} (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id    UUID NOT NULL,
    name             VARCHAR(200) NOT NULL,
    sql              TEXT NOT NULL,
    sql_sha256       CHAR(64) NOT NULL,
    statement_count  INT NOT NULL,
    warnings         JSONB NOT NULL DEFAULT '[]'::jsonb,
    dry_run          JSONB,
    status           VARCHAR(16) NOT NULL DEFAULT 'pending',
    proposed_by_token UUID,
    proposed_by_user UUID,
    proposed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    reviewed_by      UUID,
    reviewed_at      TIMESTAMPTZ,
    review_note      TEXT,
    approved_sha256  CHAR(64),
    applied_by_token UUID,
    applied_at       TIMESTAMPTZ,
    result           JSONB
)
"""

_SUMMARY = (
    "id::text AS id, name, status, statement_count, sql_sha256, warnings, proposed_at, "
    "reviewed_at, review_note, applied_at"
)


class MigrationStore:
    def __init__(self, platform_url: str, *, table: str = "public.mcp_migrations") -> None:
        if not _TABLE.match(table):
            raise ValueError(f"not a plain schema.table name: {table!r}")
        self._url = platform_url
        self._table = table

    async def _run(self, method: str, sql: str, *args: Any) -> Any:
        try:
            conn = await connect_platform(self._url)
        except (OSError, asyncpg.PostgresError) as exc:
            raise DatabaseUnavailableError(
                "the platform database, where migrations are reviewed, is unreachable. "
                "Retry shortly."
            ) from exc
        try:
            return await getattr(conn, method)(sql.format(table=self._table), *args)
        except asyncpg.UndefinedTableError as exc:
            raise FeatureDisabledError(
                "reviewed migrations are not set up in the control plane yet: deploy the "
                "current dashboard and save any connection, which creates the table."
            ) from exc
        finally:
            await conn.close()

    async def propose(
        self,
        *,
        connection_id: str,
        token_id: str | None,
        user_id: str | None,
        name: str,
        sql: str,
        statement_count: int,
        warnings: list[str],
        dry_run: dict[str, Any],
        auto_approve: bool = False,
    ) -> dict[str, Any]:
        # $4 and $10 are each used twice; the explicit casts give every use one type.
        row = await self._run(
            "fetchrow",
            "INSERT INTO {table} (connection_id, name, sql, sql_sha256, statement_count, "
            "warnings, dry_run, proposed_by_token, proposed_by_user, "
            "status, approved_sha256, reviewed_at, review_note) "
            "VALUES ($1, $2, $3, $4::text, $5, $6::jsonb, $7::jsonb, $8, $9, "
            "CASE WHEN $10::boolean THEN 'approved' ELSE 'pending' END, "
            "CASE WHEN $10::boolean THEN $4::text END, "
            "CASE WHEN $10::boolean THEN now() END, "
            "CASE WHEN $10::boolean THEN $11::text END) "
            f"RETURNING {_SUMMARY}",
            _uuid(connection_id),
            name,
            sql,
            sql_sha256(sql),
            statement_count,
            json.dumps(warnings),
            json.dumps(dry_run, default=str),
            _uuid_or_none(token_id),
            _uuid_or_none(user_id),
            auto_approve,
            AUTO_APPROVAL_NOTE,
        )
        return dict(row)

    async def list(
        self, *, connection_id: str, status: str | None, limit: int
    ) -> list[dict[str, Any]]:
        rows = await self._run(
            "fetch",
            f"SELECT {_SUMMARY} FROM {{table}} WHERE connection_id = $1 "
            "AND ($2::text IS NULL OR status = $2) ORDER BY proposed_at DESC LIMIT $3",
            _uuid(connection_id),
            status,
            limit,
        )
        return [dict(r) for r in rows]

    async def claim(
        self, *, connection_id: str, migration_id: str, token_id: str | None
    ) -> dict[str, Any]:
        """Move an approved migration to ``applying`` and return its text, or refuse
        saying exactly why not."""
        mid = _uuid(migration_id)
        row = await self._run(
            "fetchrow",
            "UPDATE {table} SET status = 'applying', applied_by_token = $3 "
            "WHERE id = $1 AND connection_id = $2 AND status = 'approved' "
            "AND approved_sha256 = sql_sha256 "
            "RETURNING id::text AS id, name, sql, sql_sha256",
            mid,
            _uuid(connection_id),
            _uuid_or_none(token_id),
        )
        if row is not None:
            claimed = dict(row)
            if sql_sha256(claimed["sql"]) != claimed["sql_sha256"]:
                # The stored text was edited behind the approval's back.
                await self.finish(
                    migration_id=claimed["id"],
                    status="failed",
                    result={"error": "the stored text no longer matches what was approved"},
                )
                raise InvalidArgumentError(
                    "this migration's stored text no longer matches the text that was "
                    "approved, so it was not run. Propose it again for a fresh review."
                )
            return claimed

        current = await self._run(
            "fetchrow",
            "SELECT status, approved_sha256, sql_sha256 FROM {table} "
            "WHERE id = $1 AND connection_id = $2",
            mid,
            _uuid(connection_id),
        )
        if current is None:
            raise InvalidArgumentError(
                f"there is no migration {migration_id} for this connection; see "
                "list_migrations."
            )
        status = current["status"]
        reasons = {
            "pending": "it is waiting for an administrator to approve it in the dashboard",
            "rejected": "an administrator rejected it",
            "applying": "it is being applied by another call right now",
            "applied": "it has already been applied",
            "failed": "it failed when applied; propose a corrected version",
        }
        reason = reasons.get(status, f"its status is {status}")
        if status == "approved":
            reason = "its text changed after it was approved; propose it again"
        raise InvalidArgumentError(f"migration {migration_id} cannot be applied: {reason}.")

    async def finish(
        self, *, migration_id: str, status: str, result: dict[str, Any]
    ) -> None:
        await self._run(
            "execute",
            "UPDATE {table} SET status = $2, applied_at = now(), result = $3::jsonb "
            "WHERE id = $1",
            _uuid(migration_id),
            status,
            json.dumps(result, default=str),
        )


def _uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        raise InvalidArgumentError(f"{value!r} is not a migration id.") from None


def _uuid_or_none(value: str | None) -> uuid.UUID | None:
    return uuid.UUID(value) if value else None
