"""Shape checks and identity for target connection strings.

The control plane stores DSNs encrypted, so a corrupted value decrypts perfectly and
only fails at ``asyncpg.connect`` time - several layers away from the cause, reported
as a generic "database unavailable".  Validating the shape right after decryption turns
that into a configuration error the operator can act on.

Mirrors ``brandlocus-web/lib/dsn.ts``; keep the two in step.
"""

from __future__ import annotations

import hashlib
import re

_SCHEME_RE = re.compile(r"^(postgres|postgresql)://", re.IGNORECASE)


def is_postgres_dsn(dsn: object) -> bool:
    """True when ``dsn`` has the shape of a PostgreSQL connection URI.

    Deliberately structural rather than exhaustive: it rejects the values that cannot
    possibly connect (a bare password, a masked placeholder, an empty string) without
    second-guessing the many legitimate spellings of a real DSN.
    """
    if not isinstance(dsn, str):
        return False

    candidate = dsn.strip()
    if not candidate or not _SCHEME_RE.match(candidate):
        return False

    # A literal space can never appear in a URI; credentials must percent-encode it.
    if any(ch.isspace() for ch in candidate):
        return False

    authority = re.split(r"[/?#]", _SCHEME_RE.sub("", candidate), maxsplit=1)[0]
    if not authority:
        return False

    # Credentials may contain "@" themselves; the host follows the last one.
    host_port = authority[authority.rfind("@") + 1 :]
    if host_port.startswith("["):  # IPv6 literal
        closing = host_port.find("]")
        if closing < 2:
            return False
        host, port = host_port[: closing + 1], host_port[closing + 1 :].lstrip(":")
    else:
        host, _, port = host_port.partition(":")

    if not host:
        return False

    return not port or port.isdigit()


def dsn_digest(dsn: str) -> str:
    """Short, non-reversible identity for a DSN, safe to use in pool keys and logs."""
    return hashlib.sha256(dsn.encode("utf-8")).hexdigest()[:16]
