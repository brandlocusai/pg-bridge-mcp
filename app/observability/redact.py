"""Secret scrubbing for logs and error messages (L1).

Structured logging is an exfiltration path if it is not filtered: asyncpg error text can
carry a DSN, tool arguments can carry credentials, and a stray ``repr()`` of settings
would print everything. This module is used in two places — as a structlog processor and
by the MCP error boundary — so a secret cannot reach a log line or a client message
through either route.

Redaction here is defence in depth, not the primary control. The primary control is that
we never *put* secrets in log events; this catches the cases we did not anticipate.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "***REDACTED***"

# Keys whose value is always secret, no matter what it looks like.
_SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "database_url",
        "dsn",
        "mcp_secret",
        "password",
        "passwd",
        "pgpassword",
        "secret",
        "token",
        "api_key",
        "apikey",
        "bearer",
        "credentials",
        "set_cookie",
        "cookie",
    }
)

# Catches a DSN even when it arrives inside prose, e.g. an asyncpg connection error.
_DSN_PATTERN = re.compile(
    r"(?P<scheme>postgres(?:ql)?://)(?P<user>[^:/@\s]+):(?P<password>[^@/\s]+)@",
    re.IGNORECASE,
)

_MAX_EVENT_CHARS = 8_192


class Redactor:
    """Scrubs secrets from arbitrary log values.

    Built once at startup from :meth:`Settings.redaction_targets`, so it can match the
    *literal* secret values in play rather than only guessing from key names.
    """

    def __init__(
        self,
        literals: tuple[str, ...] = (),
        *,
        max_chars: int = _MAX_EVENT_CHARS,
    ) -> None:
        # Longest first: redacting a DSN before its embedded password means the shorter
        # match cannot leave a fragment behind.
        candidates = {v for v in literals if v and len(v) >= 6}
        self._literals = tuple(sorted(candidates, key=len, reverse=True))
        self._max_chars = max_chars

    def scrub_text(self, text: str) -> str:
        for literal in self._literals:
            if literal in text:
                text = text.replace(literal, REDACTED)
        text = _DSN_PATTERN.sub(rf"\g<scheme>\g<user>:{REDACTED}@", text)
        if len(text) > self._max_chars:
            text = text[: self._max_chars] + f"...[truncated {len(text) - self._max_chars} chars]"
        return text

    def scrub_value(self, value: Any, *, key: str | None = None) -> Any:
        if key is not None and key.lower() in _SENSITIVE_KEYS:
            return REDACTED
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, dict):
            return {k: self.scrub_value(v, key=str(k)) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            scrubbed = [self.scrub_value(v) for v in value]
            return type(value)(scrubbed) if isinstance(value, tuple) else scrubbed
        return value

    def __call__(self, _logger: Any, _method: str, event_dict: dict[str, Any]) -> dict[str, Any]:
        """structlog processor entry point."""
        return {k: self.scrub_value(v, key=str(k)) for k, v in event_dict.items()}


def truncate_sql(sql: str, limit: int = 2_000) -> str:
    """Shorten SQL for logging.

    A 1 MB query in a log line is its own kind of incident, and the tail of a long query
    is rarely what you need when reading logs.
    """
    collapsed = " ".join(sql.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[:limit] + f"...[truncated, {len(collapsed)} chars total]"


def fingerprint(value: str) -> str:
    """A short, non-reversible tag for a presented credential.

    Lets you correlate repeated failed attempts from one client in logs without ever
    writing the credential itself.
    """
    import hashlib

    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
