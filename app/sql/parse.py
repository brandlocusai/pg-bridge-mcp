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
import itertools
import logging
import re
from dataclasses import dataclass, field
from typing import cast

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, SqlglotError
from sqlglot.tokenizer_core import Token, TokenType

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

    object_kind: str | None = None
    """For CREATE/DROP/ALTER: what kind of object (``TABLE``, ``SCHEMA``, ``DATABASE``)."""

    schema_targets: tuple[str, ...] = ()
    """For CREATE/DROP SCHEMA: the schemas created or dropped.

    Kept apart from ``tables`` because a schema is not a table reference, and treating
    it as one is how ``DROP SCHEMA auth CASCADE`` used to pass an allow-list of
    ``public``: the target carried no schema-qualified table name, so nothing checked it.
    """

    alter_actions: tuple[str, ...] = ()
    """For ALTER: one normalised name per action, e.g. ``add_column``, ``enable_rls``."""

    target: TableRef | None = None
    """The relation a DML, CREATE or ALTER statement acts on, as written (possibly
    unqualified). ``tables`` also holds every table it merely reads."""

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
    if isinstance(node, exp.Command):
        recognised = _alter_table_command(node)
        if recognised is not None:
            return recognised

    kind = _root_kind(node)
    command_hint = _command_hint(node) if kind is StatementKind.UNKNOWN else None

    selects_into = bool(node.find(exp.Into))
    writes = _has_write_node(node) or selects_into
    locking = bool(node.find(exp.Lock)) and kind is StatementKind.SELECT

    object_kind: str | None = None
    schema_targets: tuple[str, ...] = ()
    alter_actions: tuple[str, ...] = ()
    if isinstance(node, (exp.Create, exp.Drop, exp.Alter)):
        object_kind = str(node.args.get("kind") or "").upper() or None
    if object_kind == "SCHEMA":
        schema_targets = _schema_targets(node)
    if isinstance(node, exp.Alter):
        alter_actions = tuple(_alter_action(action) for action in node.args.get("actions") or ())

    return ParsedStatement(
        kind=kind,
        writes=writes,
        sql=node.sql(dialect=DIALECT),
        tables=_tables(node),
        functions=_functions(node),
        command_hint=command_hint,
        selects_into=selects_into,
        locking=locking,
        object_kind=object_kind,
        schema_targets=schema_targets,
        alter_actions=alter_actions,
        target=_target(node) if object_kind != "SCHEMA" else None,
    )


def _target(node: exp.Expression) -> TableRef | None:
    """The relation written to, for statements that write to exactly one."""
    if not isinstance(
        node, (exp.Insert, exp.Update, exp.Delete, exp.Merge, exp.Create, exp.Alter)
    ):
        return None
    target = node.this
    if isinstance(target, exp.Schema):  # CREATE TABLE t (...), INSERT INTO t (cols)
        target = target.this
    if isinstance(target, exp.Table) and target.name:
        # Folded the way PostgreSQL folds them, because callers re-quote these names to
        # look the relation up: `CREATE TABLE Foo` creates foo, not "Foo".
        schema = target.args.get("db")
        return TableRef(
            schema=_folded(schema) if isinstance(schema, exp.Identifier) else None,
            name=_folded(target.this) if isinstance(target.this, exp.Identifier) else target.name,
        )
    return None


def _folded(identifier: exp.Identifier) -> str:
    name = str(identifier.this)
    return name if identifier.quoted else name.lower()


def _schema_targets(node: exp.Expression) -> tuple[str, ...]:
    """The schema names a CREATE/DROP SCHEMA acts on.

    sqlglot represents each as a ``Table`` whose *schema* part (``db``) is the name and
    whose table part is empty, which is why the table-reference walk never saw them.
    """
    candidates = [node.this] if isinstance(node, exp.Create) else node.args.get("tables") or []
    names: list[str] = []
    for target in candidates:
        if isinstance(target, exp.Table):
            name = target.db or target.name
            if name:
                names.append(name)
    return tuple(names)


def _alter_action(action: exp.Expression) -> str:
    """Normalise one sqlglot ALTER action to the name the policy allow-lists.

    Anything not named here becomes its class name, which the policy does not list and
    therefore refuses: new sqlglot action types fail closed.
    """
    if isinstance(action, exp.ColumnDef):
        return "add_column"
    if isinstance(action, exp.AddConstraint):
        return "add_constraint"
    if isinstance(action, exp.Drop):
        dropped = str(action.args.get("kind") or "").upper()
        return {"COLUMN": "drop_column", "CONSTRAINT": "drop_constraint"}.get(
            dropped, f"drop_{dropped.lower() or 'unknown'}"
        )
    if isinstance(action, exp.AlterColumn):
        return "alter_column"
    if isinstance(action, exp.RenameColumn):
        return "rename_column"
    if isinstance(action, exp.AlterRename):
        return "rename"
    return type(action).__name__.lower()


# ALTER TABLE forms sqlglot does not model (it returns them as an opaque Command), which
# are recognised here by an exact token grammar. Keyword sequence -> action name. The
# grammar admits one action per statement and nothing else, so anything unexpected -
# a second action, an OWNER TO, a SET SCHEMA - is not recognised and stays refused.
_ALTER_TABLE_COMMAND_ACTIONS: dict[tuple[str, ...], str] = {
    ("ENABLE", "ROW", "LEVEL", "SECURITY"): "enable_rls",
    ("DISABLE", "ROW", "LEVEL", "SECURITY"): "disable_rls",
    ("ENABLE", "TRIGGER"): "enable_trigger",
    ("DISABLE", "TRIGGER"): "disable_trigger",
}

_UNQUOTED_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*\Z")


def _alter_table_command(node: exp.Command) -> ParsedStatement | None:
    """Recognise ``ALTER TABLE [IF EXISTS] [ONLY] name <action>`` for the forms above.

    Returns ``None`` for anything that does not match exactly, which leaves the statement
    classified as UNKNOWN and therefore refused.
    """
    text = node.sql(dialect=DIALECT)
    try:
        tokens = sqlglot.Dialect.get_or_raise(DIALECT).tokenize(text)
    except SqlglotError:
        return None
    words = [t for t in tokens if t.token_type is not TokenType.SEMICOLON]

    def keyword(index: int) -> str:
        if index >= len(words) or words[index].token_type is TokenType.IDENTIFIER:
            return ""  # a quoted identifier is never a keyword
        return words[index].text.upper()

    if keyword(0) != "ALTER" or keyword(1) != "TABLE":
        return None
    pos = 2
    if keyword(pos) == "IF" and keyword(pos + 1) == "EXISTS":
        pos += 2
    if keyword(pos) == "ONLY":
        pos += 1

    table, pos = _qualified_name(words, pos)
    if table is None:
        return None
    if pos < len(words) and words[pos].token_type is TokenType.STAR:
        pos += 1  # "name *": include descendant tables, PostgreSQL's default anyway

    for sequence, action in _ALTER_TABLE_COMMAND_ACTIONS.items():
        end = pos + len(sequence)
        if tuple(keyword(i) for i in range(pos, end)) != sequence:
            continue
        rest = words[end:]
        if action.endswith("_trigger"):
            # Exactly one trigger name, or USER (every non-internal trigger). ALL is
            # deliberately not accepted: it includes the internal triggers that enforce
            # foreign keys, so disabling it switches off referential integrity.
            if len(rest) != 1 or not _is_trigger_target(rest[0]):
                return None
        elif rest:
            return None
        return ParsedStatement(
            kind=StatementKind.ALTER,
            writes=True,
            sql=text,
            tables=(table,),
            object_kind="TABLE",
            alter_actions=(action,),
            target=table,
        )
    return None


def _is_trigger_target(token: Token) -> bool:
    """A quoted trigger name, an unquoted one, or USER - never ALL."""
    if token.token_type is TokenType.IDENTIFIER:
        return True
    word = token.text.upper()
    return word == "USER" or (word != "ALL" and bool(_UNQUOTED_IDENTIFIER.match(token.text)))


def _qualified_name(words: list[Token], pos: int) -> tuple[TableRef | None, int]:
    """Read ``name`` or ``schema.name`` at ``pos``; unquoted parts fold to lower case."""
    parts: list[str] = []
    while True:
        if pos >= len(words):
            return None, pos
        token = words[pos]
        if token.token_type is TokenType.IDENTIFIER:
            parts.append(token.text)
        elif _UNQUOTED_IDENTIFIER.match(token.text):
            parts.append(token.text.lower())
        else:
            return None, pos
        pos += 1
        if pos < len(words) and words[pos].token_type is TokenType.DOT and len(parts) < 2:
            pos += 1
            continue
        break
    if len(parts) == 2:
        return TableRef(schema=parts[0], name=parts[1]), pos
    return TableRef(schema=None, name=parts[0]), pos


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
    rendered = node.sql(dialect=DIALECT).strip()
    keyword = str(node.this or "").strip().lower()
    if not keyword:
        keyword = rendered.split(None, 1)[0].lower() if rendered else ""
    if not keyword:
        return None
    if keyword in ("alter", "create", "drop"):
        return _privilege_hint(keyword.upper(), rendered.upper().split())
    return _COMMAND_HINTS.get(keyword, keyword.upper())


def _privilege_hint(verb: str, words: list[str]) -> str:
    """Name role, system, privilege and ownership changes specifically.

    These are refused in every configuration, so the message should say so rather than
    suggest that enabling DDL would help.
    """
    second = words[1] if len(words) > 1 else ""
    if second in ("ROLE", "USER", "GROUP"):
        return f"{verb} ROLE"
    if verb == "ALTER" and second == "SYSTEM":
        return "ALTER SYSTEM"
    if verb == "ALTER" and second == "DEFAULT":
        return "ALTER DEFAULT PRIVILEGES"
    if any(a == "OWNER" and b == "TO" for a, b in itertools.pairwise(words)):
        return "OWNER TO"
    return verb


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
