"""Identifier handling and the structural guarantees behind generated SQL.

The CRUD and read tools have to interpolate identifiers, because PostgreSQL cannot
parameterize a table or column name. These tests cover the two layers that make that
safe — validation and quoting — plus two *structural* assertions over the source itself,
which are the only way to check a property that holds across the whole codebase rather
than at one call site.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from app.exceptions import IdentifierError
from app.sql.identifiers import (
    MAX_IDENTIFIER_BYTES,
    column_list,
    qualified_name,
    quote_identifier,
    validate_identifier,
    validate_order_direction,
)

pytestmark = pytest.mark.security

APP_ROOT = pathlib.Path(__file__).resolve().parents[2] / "app"


# --- quoting ---------------------------------------------------------------------------


def test_embedded_quote_is_doubled() -> None:
    """The core escape. Without it, a name containing ``"`` ends the identifier early."""
    assert quote_identifier('we"ird') == '"we""ird"'


@pytest.mark.parametrize(
    "hostile",
    [
        'users" ; DROP TABLE users; --',
        'users"',
        '" OR "1"="1',
        'x" ) ; DELETE FROM users WHERE "1"="1',
    ],
)
def test_injection_attempts_stay_inside_one_quoted_identifier(hostile: str) -> None:
    """A quoted identifier cannot break out into new SQL syntax.

    The result must be a single ``"..."`` token: opening and closing quote, with every
    interior quote doubled, so nothing inside is parsed as SQL.
    """
    quoted = quote_identifier(hostile)
    assert quoted.startswith('"') and quoted.endswith('"')
    inner = quoted[1:-1]
    # No lone quote survives inside: every " is part of a doubled pair.
    assert inner.replace('""', "") .count('"') == 0


def test_identifiers_are_always_quoted_never_conditionally() -> None:
    """Always quoting keeps case handling predictable.

    An unquoted identifier is folded to lower case by PostgreSQL, so quoting "only when
    needed" would make ``MyTable`` and ``mytable`` resolve differently depending on a
    heuristic.
    """
    assert quote_identifier("simple") == '"simple"'
    assert quote_identifier("MixedCase") == '"MixedCase"'


# --- validation ------------------------------------------------------------------------


def test_null_byte_is_rejected() -> None:
    """A NUL terminates the string inside libpq, so the server would see a different
    identifier than the one we validated."""
    with pytest.raises(IdentifierError):
        validate_identifier("users\x00extra")


@pytest.mark.parametrize("bad", ["a\nb", "a\rb", "a\tb", "a\x1bb", "a\x7fb"])
def test_control_characters_are_rejected(bad: str) -> None:
    with pytest.raises(IdentifierError):
        validate_identifier(bad)


@pytest.mark.parametrize("empty", ["", None, 0])
def test_empty_or_non_string_identifiers_are_rejected(empty: object) -> None:
    with pytest.raises(IdentifierError):
        validate_identifier(empty)  # type: ignore[arg-type]


def test_over_length_identifier_is_rejected() -> None:
    """PostgreSQL silently truncates past NAMEDATALEN, which would make our catalog
    existence check disagree with what actually runs."""
    with pytest.raises(IdentifierError):
        validate_identifier("a" * (MAX_IDENTIFIER_BYTES + 1))
    validate_identifier("a" * MAX_IDENTIFIER_BYTES)


def test_length_limit_is_measured_in_bytes_not_characters() -> None:
    """NAMEDATALEN is a byte limit, and a multi-byte name can pass a character count
    while being rejected by the server."""
    # 32 three-byte characters is 96 bytes: under the character limit, over the byte one.
    with pytest.raises(IdentifierError):
        validate_identifier("中" * 32)


def test_legal_unicode_identifiers_are_accepted() -> None:
    """Refusing these would break real schemas; quoting already makes them safe."""
    for name in ("café", "naïve", "日本", "Ω"):
        assert quote_identifier(name) == f'"{name}"'


# --- composition -----------------------------------------------------------------------


def test_qualified_name_is_always_schema_qualified() -> None:
    """Generated SQL must not depend on ``search_path``, which a pooled connection may
    not have set the way we expect."""
    assert qualified_name("public", "users") == '"public"."users"'


def test_column_list_quotes_every_entry() -> None:
    assert column_list(["a", "b c"]) == '"a", "b c"'


def test_empty_column_list_is_rejected() -> None:
    with pytest.raises(IdentifierError):
        column_list([])


@pytest.mark.parametrize("direction", ["ASC", "asc", "DESC", " desc "])
def test_sort_direction_allow_list_accepts_only_asc_and_desc(direction: str) -> None:
    assert validate_order_direction(direction) in ("ASC", "DESC")


@pytest.mark.parametrize(
    "hostile",
    ["ASC; DROP TABLE users", "ASC, (SELECT 1)", "", "ASCENDING", "ASC NULLS FIRST"],
)
def test_sort_direction_rejects_anything_else(hostile: str) -> None:
    """This position in the SQL is a keyword, not an identifier, so no quoting could
    make arbitrary input safe. An allow-list is the only correct approach."""
    with pytest.raises(IdentifierError):
        validate_order_direction(hostile)


# --- structural assertions over the source ---------------------------------------------


def _iter_python_files(*relative: str) -> list[pathlib.Path]:
    out: list[pathlib.Path] = []
    for part in relative:
        target = APP_ROOT / part
        out.extend(sorted(target.rglob("*.py")) if target.is_dir() else [target])
    return out


def test_user_sql_never_reaches_conn_execute() -> None:
    """``conn.execute()`` must not appear on any user-SQL path.

    asyncpg's ``execute()`` uses the simple query protocol when given no arguments, and
    its own docstring notes it "can execute many SQL commands at once" — so
    ``SELECT 1; DROP TABLE users`` would run both halves. ``fetch``/``fetchval``/
    ``cursor``/``prepare`` all use the extended protocol, which refuses multi-statement
    input at the wire level.

    That protocol-level refusal is a second, independent layer behind the parser's own
    multi-statement check, and this test is what keeps it true: it fails if a future
    change reintroduces ``execute()`` on a path that carries submitted SQL.
    """
    offenders: list[str] = []
    user_sql_paths = (
        "db/execute.py",
        # execute_transaction runs submitted statements; backup_query appends a
        # submitted SELECT to CREATE TABLE ... AS; the rest build SQL around them.
        "db/transaction.py",
        "db/backups.py",
        "db/deletes.py",
        "db/exposure.py",
        "db/effects.py",
        # reviewed migrations: split here, each statement sent on the extended protocol
        "db/migration.py",
        "tools",
        "catalog",
    )
    for path in _iter_python_files(*user_sql_paths):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "execute"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in ("conn", "connection")
            ):
                offenders.append(f"{path.relative_to(APP_ROOT)}:{node.lineno}")

    assert not offenders, (
        "conn.execute() found on a user-SQL path, which would allow chained statements: "
        + ", ".join(offenders)
        + ". Use fetch/fetchval/cursor/prepare instead."
    )


def test_pure_layers_do_not_import_the_mcp_sdk() -> None:
    """L0-L3 must stay free of the MCP SDK.

    This is what keeps the security corpus fast and dependency-light, and it prevents the
    layering from quietly rotting: the moment a database or SQL module imports ``mcp``,
    every test touching it drags in the SDK, and the error-translation boundary stops
    being a single place.
    """
    pure = _iter_python_files(
        "exceptions.py",
        "version.py",
        "config",
        "observability",
        "sql",
        "db",
        "catalog",
    )
    offenders: list[str] = []
    for path in pure:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                if name == "mcp" or name.startswith(("mcp.", "mcp_types")):
                    offenders.append(f"{path.relative_to(APP_ROOT)}:{node.lineno} imports {name}")

    assert not offenders, "MCP SDK imported below the boundary: " + "; ".join(offenders)
