"""SQL classification via sqlglot (L2).

Pure: no database, no MCP SDK, no settings. This is half of the security core and its
entire test corpus runs in milliseconds with nothing installed but sqlglot.

Two design commitments worth stating plainly, because getting either wrong silently
defeats read-only mode:

1. **We walk the whole tree, not the root node.** Several statements present a benign
   ``SELECT`` at the top and write underneath:
   ``WITH x AS (INSERT ... RETURNING *) SELECT * FROM x``, ``SELECT ... INTO t``,
   ``CREATE TABLE AS SELECT``. Root inspection passes all three.
2. **Unparseable means refused.** sqlglot does not model every PostgreSQL form
   (dollar-quoted function bodies, some ``ALTER`` variants, ``VACUUM``). Anything it
   cannot classify is denied, so gaps in the parser fail closed rather than open.
"""

from __future__ import annotations

import enum
import logging
from dataclasses import dataclass, field
from typing import cast

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, SqlglotError

DIALECT = "postgres"

# sqlglot logs "contains unsupported syntax. Falling back to parsing as a 'Command'" at
# WARNING for every statement it does not model. That is the *expected* path for VACUUM,
# DO, LISTEN and friends, all of which we refuse anyway, so leaving it enabled means one
# spurious warning per refused statement. The refusal itself is logged by the policy
# layer with far better context.
logging.getLogger("sqlglot").setLevel(logging.ERROR)


class StatementKind(enum.StrEnum):
    """What a statement does, at the granularity our policy cares about."""

    SELECT = "select"
    """A pure read: SELECT, VALUES, a set operation, or a read-only CTE."""

    EXPLAIN = "explain"
    DESCRIBE = "describe"
    SHOW = "show"

    INSERT = "insert"
    UPDATE = "update"
    DELETE = "delete"
    MERGE = "merge"

    CREATE = "create"
    DROP = "drop"
    ALTER = "alter"
    TRUNCATE = "truncate"

    GRANT = "grant"
    REVOKE = "revoke"
    COPY = "copy"
    SET = "set"
    LOCK = "lock"
    CALL = "call"
    KILL = "kill"
    ATTACH = "attach"

    UNKNOWN = "unknown"
    """sqlglot produced an ``exp.Command`` or a node we do not model.

    VACUUM, REINDEX, ALTER SYSTEM, DO, DISCARD, LISTEN and friends all land here. They
    are refused by the allow-list without needing individual handling, which is the
    point of classifying unknowns as unknown rather than guessing.
    """


# Nodes that mutate data or schema, wherever they appear in the tree.
_WRITE_NODES: tuple[type[exp.Expression], ...] = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.TruncateTable,
    exp.Grant,
    exp.Revoke,
    exp.Copy,
    exp.Kill,
    exp.Attach,
)

_ROOT_KINDS: tuple[tuple[type[exp.Expression], StatementKind], ...] = (
    # Order matters: the first match wins, so specific types precede general ones.
    (exp.Insert, StatementKind.INSERT),
    (exp.Update, StatementKind.UPDATE),
    (exp.Delete, StatementKind.DELETE),
    (exp.Merge, StatementKind.MERGE),
    (exp.TruncateTable, StatementKind.TRUNCATE),
    (exp.Drop, StatementKind.DROP),
    (exp.Alter, StatementKind.ALTER),
    (exp.Create, StatementKind.CREATE),
    (exp.Grant, StatementKind.GRANT),
    (exp.Revoke, StatementKind.REVOKE),
    (exp.Copy, StatementKind.COPY),
    (exp.Kill, StatementKind.KILL),
    (exp.Attach, StatementKind.ATTACH),
    (exp.Lock, StatementKind.LOCK),
    (exp.Set, StatementKind.SET),
    (exp.Describe, StatementKind.DESCRIBE),
    (exp.Show, StatementKind.SHOW),
    (exp.Select, StatementKind.SELECT),
    (exp.Union, StatementKind.SELECT),
    (exp.SetOperation, StatementKind.SELECT),
    (exp.Subquery, StatementKind.SELECT),
    (exp.Values, StatementKind.SELECT),
)

# Bare keywords that reach us as exp.Command, kept only to produce a better error
# message than "unknown statement". Never used to *allow* anything.
_COMMAND_HINTS: dict[str, str] = {
    "vacuum": "VACUUM",
    "reindex": "REINDEX",
    "cluster": "CLUSTER",
    "analyze": "ANALYZE",
    "discard": "DISCARD",
    "reset": "RESET",
    "do": "DO",
    "call": "CALL",
    "listen": "LISTEN",
    "notify": "NOTIFY",
    "unlisten": "UNLISTEN",
    "prepare": "PREPARE",
    "execute": "EXECUTE",
    "deallocate": "DEALLOCATE",
    "refresh": "REFRESH MATERIALIZED VIEW",
    "comment": "COMMENT",
    "security": "SECURITY LABEL",
    "checkpoint": "CHECKPOINT",
    "load": "LOAD",
    "import": "IMPORT FOREIGN SCHEMA",
}


@dataclass(frozen=True)
class TableRef:
    schema: str | None
    name: str

    def __str__(self) -> str:
        return f"{self.schema}.{self.name}" if self.schema else self.name


@dataclass(frozen=True)
class ParsedStatement:
    """The facts the policy layer needs, extracted once."""

    kind: StatementKind
    writes: bool
    """True if *any* node in the tree mutates, regardless of the root's kind."""

    sql: str
    tables: tuple[TableRef, ...] = ()
    functions: tuple[str, ...] = ()
    command_hint: str | None = None
    selects_into: bool = False
    """``SELECT ... INTO t``, which creates a table despite a SELECT root."""

    locking: bool = False
    """``SELECT ... FOR UPDATE/SHARE``, which takes row locks."""

    detail: dict[str, str] = field(default_factory=dict)


class SqlParseFailure(Exception):
    """sqlglot could not parse the input. Callers must treat this as a refusal."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def split_statements(sql: str) -> list[exp.Expression]:
    """Parse into one AST per statement.

    ``sqlglot.parse`` returns ``list[Expr | None]``; the ``None`` entries come from empty
    fragments such as a trailing semicolon, so they are filtered before the caller counts
    statements. Without this, ``"SELECT 1;"`` would look like two statements and every
    well-formed query with a trailing semicolon would be rejected.
    """
    try:
        parsed = sqlglot.parse(sql, dialect=DIALECT)
    except ParseError as exc:
        raise SqlParseFailure(f"could not parse SQL: {_first_line(str(exc))}") from None
    except SqlglotError as exc:
        raise SqlParseFailure(f"could not parse SQL: {_first_line(str(exc))}") from None
    except RecursionError:
        # Deeply nested input is a denial-of-service shape, not a query.
        raise SqlParseFailure("SQL is nested too deeply to analyse safely") from None

    # sqlglot annotates its return as `list[Expr | None]`, using its own `Expr` alias.
    # These are `Expression` instances at runtime; the cast records that, and dropping
    # the None entries is the only narrowing that actually matters here.
    statements = cast("list[exp.Expression]", [node for node in parsed if node is not None])
    if not statements:
        raise SqlParseFailure("no SQL statement found")
    return statements


def parse_single(sql: str) -> ParsedStatement:
    """Parse exactly one statement, refusing multi-statement input.

    Multi-statement rejection is a real control rather than hygiene. asyncpg's
    ``execute()`` uses the simple query protocol when given no arguments, and its own
    docstring notes it "can execute many SQL commands at once" — so ``SELECT 1; DROP
    TABLE users`` would run both. We also never route user SQL through ``execute()``
    (see ``app/db/execute.py``), which makes this two independent layers.
    """
    statements = split_statements(sql)
    if len(statements) > 1:
        raise SqlParseFailure(
            f"expected a single SQL statement, found {len(statements)}. "
            "Submit one statement per call; chained statements are refused."
        )
    return describe(statements[0])


def describe(node: exp.Expression) -> ParsedStatement:
    """Extract policy-relevant facts from one statement AST."""
    kind = _root_kind(node)
    command_hint = _command_hint(node) if kind is StatementKind.UNKNOWN else None

    selects_into = bool(node.find(exp.Into))
    writes = _has_write_node(node) or selects_into
    locking = bool(node.find(exp.Lock)) and kind is StatementKind.SELECT

    return ParsedStatement(
        kind=kind,
        writes=writes,
        sql=node.sql(dialect=DIALECT),
        tables=_tables(node),
        functions=_functions(node),
        command_hint=command_hint,
        selects_into=selects_into,
        locking=locking,
    )


def _root_kind(node: exp.Expression) -> StatementKind:
    # A CTE wrapper takes the kind of what it wraps, so a data-modifying CTE is not
    # mistaken for a plain read here. `writes` is what actually decides, but keeping the
    # kind honest makes error messages accurate.
    if isinstance(node, exp.With):
        inner = node.this
        if inner is not None:
            return _root_kind(inner)

    for node_type, kind in _ROOT_KINDS:
        if isinstance(node, node_type):
            return kind
    return StatementKind.UNKNOWN


def _has_write_node(node: exp.Expression) -> bool:
    """True if the tree contains a mutating node anywhere.

    This is the check that catches ``WITH x AS (INSERT ...) SELECT * FROM x`` and
    ``CREATE TABLE AS SELECT`` — statements a root-node check would wave through.
    """
    return any(isinstance(sub, _WRITE_NODES) for sub in node.walk())


def _command_hint(node: exp.Expression) -> str | None:
    """Name the refused statement for the error message.

    ``exp.Command.this`` is empty for some forms (DISCARD, LISTEN), so fall back to the
    first token of the rendered SQL. This only ever improves a refusal message — it
    never allows anything.
    """
    if not isinstance(node, exp.Command):
        return None
    keyword = str(node.this or "").strip().lower()
    if not keyword:
        rendered = node.sql(dialect=DIALECT).strip()
        keyword = rendered.split(None, 1)[0].lower() if rendered else ""
    if not keyword:
        return None
    return _COMMAND_HINTS.get(keyword, keyword.upper())


def _tables(node: exp.Expression) -> tuple[TableRef, ...]:
    """Every table-shaped object referenced.

    CTE aliases are excluded so that a policy check on schema names does not trip over
    ``WITH recent AS (...) SELECT * FROM recent``.
    """
    cte_names = {
        cte.alias_or_name.lower() for cte in node.find_all(exp.CTE) if cte.alias_or_name
    }
    refs: list[TableRef] = []
    seen: set[tuple[str | None, str]] = set()
    for table in node.find_all(exp.Table):
        name = table.name
        if not name or name.lower() in cte_names:
            continue
        schema = table.db or None
        key = (schema.lower() if schema else None, name.lower())
        if key in seen:
            continue
        seen.add(key)
        refs.append(TableRef(schema=schema, name=name))
    return tuple(refs)


def _functions(node: exp.Expression) -> tuple[str, ...]:
    """Lower-cased names of every function invoked.

    Needed because a PostgreSQL read-only transaction does *not* block side-effecting
    functions: ``pg_terminate_backend``, ``lo_import``, ``dblink_exec`` and ``setval``
    all work fine inside one. The function deny-list in ``policy.py`` is the only thing
    standing in front of them.
    """
    names: list[str] = []
    seen: set[str] = set()
    for func in node.find_all(exp.Func):
        if isinstance(func, exp.Anonymous):
            name = str(func.this or "")
        else:
            name = func.sql_names()[0] if func.sql_names() else type(func).__name__
        name = name.strip().lower()
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return tuple(names)


def _first_line(text: str) -> str:
    line = text.strip().splitlines()[0] if text.strip() else "unknown error"
    return line[:300]
