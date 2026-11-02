"""Safe identifier handling for generated SQL (L2).

The CRUD tools build SQL from structured arguments: values are always bound parameters,
but table and column *names* cannot be parameterized in PostgreSQL — they have to be
interpolated. That makes this module the injection boundary for those tools, so it is
deliberately strict and deliberately small.

Two independent defences, because either alone has a hole:

1. **Validate** the identifier's shape here (length, no NUL, no control characters).
2. **Quote** it, doubling embedded quotes, so even a name that passes validation cannot
   terminate the identifier and start a new clause.

On top of both, the CRUD tools check every name against ``pg_catalog`` before use, so an
identifier that is syntactically fine but does not exist never reaches a query.
"""

from __future__ import annotations

from app.exceptions import IdentifierError

# PostgreSQL's NAMEDATALEN - 1. Longer names are silently truncated by the server, which
# would make our catalog existence check disagree with what actually runs.
MAX_IDENTIFIER_BYTES = 63


def quote_identifier(name: str) -> str:
    """Validate and double-quote a single SQL identifier.

    Always quotes, never conditionally: an unquoted identifier is case-folded by
    PostgreSQL, so quoting only "when necessary" makes ``MyTable`` and ``mytable``
    resolve differently depending on a heuristic. Always quoting is predictable.
    """
    validate_identifier(name)
    return '"' + name.replace('"', '""') + '"'


def validate_identifier(name: str, *, what: str = "identifier") -> str:
    """Reject identifiers that cannot be safely quoted.

    Note what is *not* rejected: unicode letters, spaces, and punctuation are all legal
    in a quoted PostgreSQL identifier, and refusing them would break real schemas. Only
    the characters that defeat quoting, or that PostgreSQL itself cannot store, are
    refused.
    """
    if not isinstance(name, str) or not name:
        raise IdentifierError(f"{what} must be a non-empty string")

    if "\x00" in name:
        # A NUL byte terminates the string inside libpq, so the server would see a
        # different identifier than the one we validated.
        raise IdentifierError(f"{what} must not contain a null byte")

    # Newlines and other control characters serve no purpose in a real identifier and
    # make injected SQL far harder to spot in logs.
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise IdentifierError(f"{what} must not contain control characters")

    encoded = name.encode("utf-8")
    if len(encoded) > MAX_IDENTIFIER_BYTES:
        raise IdentifierError(
            f"{what} is {len(encoded)} bytes, which exceeds PostgreSQL's "
            f"{MAX_IDENTIFIER_BYTES}-byte limit"
        )

    return name


def qualified_name(schema: str, table: str) -> str:
    """Render a fully-qualified, quoted table reference.

    Always schema-qualified so generated SQL never depends on ``search_path``, which a
    pooled connection may not have set the way we expect.
    """
    return f"{quote_identifier(schema)}.{quote_identifier(table)}"


def relation_name(schema: str | None, table: str) -> str:
    """A quoted reference as a statement wrote it: qualified only if it was.

    For resolving an agent's own statement the way PostgreSQL will (``to_regclass``
    follows ``search_path`` for an unqualified name). Generated SQL that targets a
    relation uses ``qualified_name`` instead.
    """
    return qualified_name(schema, table) if schema else quote_identifier(table)


def column_list(columns: list[str] | tuple[str, ...]) -> str:
    """Render a quoted, comma-separated column list."""
    if not columns:
        raise IdentifierError("at least one column must be specified")
    return ", ".join(quote_identifier(c) for c in columns)


def validate_order_direction(direction: str) -> str:
    """Validate an ORDER BY direction against a fixed allow-list.

    An allow-list rather than escaping, because this position in the SQL is a keyword,
    not an identifier, and there is no quoting that would make arbitrary input safe here.
    """
    normalized = direction.strip().upper()
    if normalized not in ("ASC", "DESC"):
        raise IdentifierError(f"sort direction must be ASC or DESC, got {direction!r}")
    return normalized
