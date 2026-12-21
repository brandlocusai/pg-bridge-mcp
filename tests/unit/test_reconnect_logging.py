"""A database that stays down is retried every few seconds, but not logged every time.

From production: a refused login (SQLSTATE 28000) on the startup pool wrote the same
warning every 10 s, and the SQLSTATE alone did not say why the login was refused.
"""

from __future__ import annotations

from typing import Any

import asyncpg
import pytest

from app.db import pool as pool_mod
from app.db.pool import Database

REFUSED = 'no pg_hba.conf entry for host "10.0.0.5", user "mcp", database "app", no encryption'


class _RecordingLog:
    def __init__(self) -> None:
        self.warnings: list[dict[str, Any]] = []

    def warning(self, event: str, **fields: Any) -> None:
        self.warnings.append({"event": event, **fields})

    def info(self, *_args: Any, **_kwargs: Any) -> None:
        pass


class _Clock:
    """Stands in for the ``time`` module inside app.db.pool only, never the event loop."""

    def __init__(self, step: float) -> None:
        self.now = 0.0
        self.step = step

    def monotonic(self) -> float:
        self.now += self.step
        return self.now


async def _retry(
    monkeypatch: pytest.MonkeyPatch,
    failures: list[BaseException],
    *,
    step: float,
    logged: str | None,
) -> list[dict[str, Any]]:
    """Run the real retry loop: each attempt raises the next failure, then one succeeds."""
    db = Database(object())  # type: ignore[arg-type]  # _open is replaced below
    outcomes = iter(failures)

    async def fake_open() -> None:
        exc = next(outcomes, None)
        if exc is not None:
            raise exc

    log = _RecordingLog()
    monkeypatch.setattr(db, "_open", fake_open)
    monkeypatch.setattr(pool_mod, "_RETRY_DELAYS", (0,))
    monkeypatch.setattr(pool_mod, "time", _Clock(step))
    monkeypatch.setattr(pool_mod, "log", log)
    await db._retry_forever(logged=logged)
    return log.warnings


def _refused() -> asyncpg.PostgresError:
    return asyncpg.InvalidAuthorizationSpecificationError(REFUSED)


async def test_the_log_names_why_the_login_was_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    warnings = await _retry(monkeypatch, [_refused()], step=10, logged=None)
    assert len(warnings) == 1
    assert warnings[0]["reason"] == "database error (SQLSTATE 28000)"
    assert "no pg_hba.conf entry" in warnings[0]["error"]


async def test_an_unchanged_failure_is_not_repeated_every_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = pool_mod._connect_error_text(_refused())
    # Twenty failures 10 s apart, all already reported at startup: nothing new to say.
    warnings = await _retry(monkeypatch, [_refused() for _ in range(20)], step=10, logged=text)
    assert warnings == []


async def test_a_long_outage_is_still_reported_every_few_minutes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = pool_mod._connect_error_text(_refused())
    warnings = await _retry(monkeypatch, [_refused() for _ in range(7)], step=100, logged=text)
    # Attempts at 200 s ... 800 s after a report at 100 s: reported at 400 s and 700 s.
    assert [w["failed_attempts"] for w in warnings] == [3, 6]


async def test_a_different_failure_is_reported_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    text = pool_mod._connect_error_text(_refused())
    failures: list[BaseException] = [_refused(), OSError("Connection refused"), _refused()]
    warnings = await _retry(monkeypatch, failures, step=10, logged=text)
    assert [w["reason"] for w in warnings] == [
        "the database host is unreachable",
        "database error (SQLSTATE 28000)",
    ]
