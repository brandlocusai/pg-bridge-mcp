"""Reviewed migrations: splitting a migration file and the floor no approval lifts (L2).

Pure, like the rest of ``app/sql``. A migration is the one place SQL this server cannot
fully analyse is allowed to run: function bodies, DO blocks, policies and extensions are
what real migration files are made of, and sqlglot models none of them. The control for
those is a person: a migration runs only after an administrator has read and approved the
exact text (see ``app/tools/migrations.py``). This module provides what a person cannot
be relied on to catch:

* **Splitting**, by a lexer that understands quotes, dollar quotes and nested comments,
  so each statement can be sent on its own over the extended protocol. User SQL still
  never reaches ``conn.execute()``, which would run a whole file - and anything appended
  to it - through the simple protocol.
* **A floor** of statements refused even when approved: permissions, roles, system and
  default-privilege changes, ownership, databases and tablespaces, COPY, session identity,
  transaction control, untrusted languages, and extensions that reach outside the
  database. Checked on every top-level statement, so approval cannot let one through.
* **Warnings** for the reviewer about what the floor cannot see into: DO blocks,
  SECURITY DEFINER functions, dynamic SQL and privileged words inside function bodies,
  and destructive statements.
"""

from __future__ import annotations

import hashlib
import itertools
import re
from dataclasses import dataclass

from app.exceptions import PostgresMCPError, SqlPolicyError
from app.sql.parse import ParsedStatement, SqlParseFailure, StatementKind, parse_single
from app.sql.policy import SqlPolicy, check_migration_statement

MAX_MIGRATION_CHARS = 512_000
MAX_MIGRATION_STATEMENTS = 500

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_IDENT_CHAR = re.compile(r"[A-Za-z0-9_$]")

_TRANSACTION_CONTROL = frozenset(
    {"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE", "ABORT"}
)
_MAINTENANCE = frozenset(
    {"VACUUM", "CHECKPOINT", "REINDEX", "CLUSTER", "LISTEN", "UNLISTEN", "DISCARD", "LOAD"}
)
# Session settings a migration may change: what pg_dump and migration tools emit, none of
# which touches identity, privileges or this server's timeouts.
_SAFE_SETTINGS = frozenset(
    {
        "search_path",
        "check_function_bodies",
        "client_min_messages",
        "client_encoding",
        "standard_conforming_strings",
        "xmloption",
        "row_security",
        "default_tablespace",
        "default_table_access_method",
        "constraints",
    }
)
# Function languages that run outside PostgreSQL's sandbox (or are native code).
_UNTRUSTED_LANGUAGES = frozenset(
    {"c", "internal", "plpythonu", "plpython2u", "plpython3u", "plperlu", "pltclu", "plsh"}
)
# Extensions that reach outside the database: other servers, files, the shell.
_REFUSED_EXTENSIONS = frozenset(
    {
        "dblink",
        "postgres_fdw",
        "file_fdw",
        "adminpack",
        "plpythonu",
        "plpython2u",
        "plpython3u",
        "plperlu",
        "pltclu",
        "plsh",
    }
)
# Words in an opaque body (function, DO block) worth a reviewer's second look.
_BODY_FLAGS = re.compile(
    r"\b(GRANT|REVOKE|ALTER\s+ROLE|CREATE\s+ROLE|ALTER\s+SYSTEM|SET\s+ROLE|"
    r"SESSION\s+AUTHORIZATION|COPY|DBLINK\w*|PG_READ_\w+|EXECUTE)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class MigrationStatement:
    index: int
    """1-based position in the file."""
    line: int
    """Line the statement starts on, for messages a person can find."""
    sql: str
    """The statement exactly as written, without its terminating semicolon."""
    words: tuple[str, ...]
    """Upper-cased words outside strings, comments, quoted names and bodies."""
    code: str
    """The statement with comments and bodies blanked; strings and names kept."""
    bodies: tuple[str, ...]
    """Dollar-quoted bodies, which this server cannot analyse."""
    parsed: ParsedStatement | None = None

    @property
    def summary(self) -> str:
        return " ".join(self.words[:4]).lower() or "statement"


@dataclass(frozen=True)
class MigrationPlan:
    statements: tuple[MigrationStatement, ...]
    sha256: str
    warnings: tuple[str, ...]


class MigrationSplitError(SqlPolicyError):
    """The text could not be split into statements (an unterminated string, say)."""

    code = "invalid_sql"


def sql_sha256(text: str) -> str:
    """The identity of a migration: what an approval is bound to."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def plan_migration(text: str, policy: SqlPolicy) -> MigrationPlan:
    """Split, check against the floor, and collect warnings. Refuses with every problem.

    One refusal naming all offending statements, rather than the first, so an agent can
    fix a file in one round trip.
    """
    if not text.strip():
        raise MigrationSplitError("the migration is empty")
    if len(text) > MAX_MIGRATION_CHARS:
        raise MigrationSplitError(
            f"the migration is {len(text)} characters; the maximum is {MAX_MIGRATION_CHARS}. "
            "Split it into several migrations."
        )
    statements = split_statements(text)
    if not statements:
        raise MigrationSplitError("the migration contains no statements, only comments")
    if len(statements) > MAX_MIGRATION_STATEMENTS:
        raise MigrationSplitError(
            f"the migration has {len(statements)} statements; the maximum is "
            f"{MAX_MIGRATION_STATEMENTS}. Split it into several migrations."
        )

    problems: list[str] = []
    warnings: list[str] = []
    checked: list[MigrationStatement] = []
    reserved = [s.lower() for s in policy.reserved_schemas]
    for statement in statements:
        where = f"statement {statement.index} (line {statement.line}, {statement.summary})"
        reason = _floor(statement) or _reserved_problem(statement, reserved)
        if reason is not None:
            problems.append(f"{where}: {reason}")
            checked.append(statement)
            continue
        try:
            parsed = _parse(statement, policy)
        except PostgresMCPError as exc:  # schema_not_allowed as well as policy refusals
            problems.append(f"{where}: {exc.message}")
            checked.append(statement)
            continue
        warnings.extend(f"{where}: {w}" for w in _warnings(statement, parsed))
        checked.append(_with_parsed(statement, parsed))

    if problems:
        raise SqlPolicyError(
            "this migration was refused and nothing ran. Fix every statement listed (the "
            "permission, role, system and ownership refusals hold even after approval): "
            + "; ".join(problems)
            + "."
        )
    return MigrationPlan(tuple(checked), sql_sha256(text), tuple(warnings))


def _with_parsed(
    statement: MigrationStatement, parsed: ParsedStatement | None
) -> MigrationStatement:
    return MigrationStatement(
        index=statement.index,
        line=statement.line,
        sql=statement.sql,
        words=statement.words,
        code=statement.code,
        bodies=statement.bodies,
        parsed=parsed,
    )


def _parse(statement: MigrationStatement, policy: SqlPolicy) -> ParsedStatement | None:
    """The statement's AST facts when sqlglot can produce them, checked against the
    connection's schema rules and the function deny-list; ``None`` when it cannot (a
    function definition, a policy), which leaves it to the floor and the reviewer."""
    if statement.bodies:
        return None
    try:
        parsed = parse_single(statement.sql)
    except SqlParseFailure:
        return None
    if parsed.kind is StatementKind.UNKNOWN:
        return None
    check_migration_statement(parsed, policy)
    return parsed


# --- the floor ---------------------------------------------------------------------------


def _reserved_problem(statement: MigrationStatement, reserved: list[str]) -> str | None:
    """The managed backup schema, named anywhere - even inside a body the server cannot
    otherwise read - is refused: backups stay reachable only through the backup tools."""
    for schema in reserved:
        pattern = re.compile(rf"\b{re.escape(schema)}\b", re.IGNORECASE)
        if pattern.search(statement.code) or any(pattern.search(b) for b in statement.bodies):
            return f"{schema} holds this server's managed backups and is not reachable from SQL"
    return None


def _pairs(words: tuple[str, ...], first: str, second: str) -> bool:
    return any(a == first and b == second for a, b in itertools.pairwise(words))


def _floor(statement: MigrationStatement) -> str | None:
    """Why this statement may never run in a migration, or ``None``."""
    w = statement.words
    if not w:
        return "it is not a SQL statement"
    first = w[0]
    second = w[1] if len(w) > 1 else ""
    third = w[2] if len(w) > 2 else ""

    if statement.sql.lstrip().startswith("\\"):
        return "psql meta-commands are not SQL; remove them"
    if first in _TRANSACTION_CONTROL or (first == "PREPARE" and second == "TRANSACTION"):
        return (
            "transaction control is refused: the server runs the whole migration as one "
            "transaction itself"
        )
    if first in ("GRANT", "REVOKE"):
        return f"{first} changes permissions"
    if first in ("CREATE", "ALTER", "DROP") and second in ("ROLE", "USER", "GROUP"):
        return "role changes are not permitted"
    if first == "ALTER" and second == "SYSTEM":
        return "ALTER SYSTEM changes server configuration"
    if first == "ALTER" and second == "DEFAULT" and third == "PRIVILEGES":
        return "ALTER DEFAULT PRIVILEGES changes permissions"
    if first == "REASSIGN" or (first == "DROP" and second == "OWNED"):
        return "ownership changes are not permitted"
    if _pairs(w, "OWNER", "TO"):
        return "OWNER TO changes ownership"
    if first in ("CREATE", "ALTER", "DROP") and second in ("DATABASE", "TABLESPACE"):
        return f"{first} {second} is outside what a migration of this database may do"
    if first == "COPY":
        return "COPY reads or writes server files and programs"
    if first == "TRUNCATE":
        return "TRUNCATE is refused; use DELETE, which a backup and a dry run can describe"
    if first in _MAINTENANCE:
        return f"{first} is a maintenance or session command, not a migration step"
    if first in ("SET", "RESET"):
        return _setting_problem(w)
    if "CONCURRENTLY" in w[:6]:
        return (
            "CONCURRENTLY cannot run inside a transaction, and a migration is one; run it "
            "separately, outside this tool"
        )
    routine = bool({"FUNCTION", "PROCEDURE"} & set(w[:5]))
    if first == "CREATE" and "LANGUAGE" in w[:5] and not routine:
        return "creating a procedural language is not permitted"
    if first == "CREATE" and "EXTENSION" in w[:4]:
        return _extension_problem(statement)
    if first == "DO" or (first == "CREATE" and routine):
        return _language_problem(statement)
    return None


def _setting_problem(words: tuple[str, ...]) -> str | None:
    if words[0] == "RESET":
        return "RESET could undo this server's guards for the session"
    rest = [x for x in words[1:] if x not in ("LOCAL", "SESSION")]
    if words[1:2] == ("SESSION",) and rest[:1] == ["AUTHORIZATION"]:
        return "SET SESSION AUTHORIZATION changes identity"
    if not rest:
        return "this SET could not be read"
    name = rest[0].lower()
    if name in ("role",):
        return "SET ROLE changes identity"
    if name not in _SAFE_SETTINGS:
        return (
            f"SET {name} is not permitted in a migration (only "
            f"{', '.join(sorted(_SAFE_SETTINGS))}). Timeouts come from apply_migration's "
            "statement_timeout_ms."
        )
    return None


_EXTENSION_NAME = re.compile(
    r"CREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?(\"?)([A-Za-z0-9_-]+)\1",
    re.IGNORECASE,
)
_LANGUAGE_NAME = re.compile(r"\bLANGUAGE\s+(['\"]?)([A-Za-z0-9_]+)\1", re.IGNORECASE)


def _extension_problem(statement: MigrationStatement) -> str | None:
    match = _EXTENSION_NAME.search(statement.code)
    if match is None:
        return "the extension's name could not be read"
    name = match.group(2).lower()
    if name in _REFUSED_EXTENSIONS:
        return f"the {name} extension reaches outside the database"
    return None


def _language_problem(statement: MigrationStatement) -> str | None:
    match = _LANGUAGE_NAME.search(statement.code)
    if match is not None and match.group(2).lower() in _UNTRUSTED_LANGUAGES:
        return f"{match.group(2)} is an untrusted language: its code runs outside the database"
    return None


# --- warnings for the reviewer ----------------------------------------------------------


def _warnings(statement: MigrationStatement, parsed: ParsedStatement | None) -> list[str]:
    w = statement.words
    found: list[str] = []
    if w[0] == "DO":
        found.append("a DO block runs code this server cannot analyse")
    if _pairs(w, "SECURITY", "DEFINER"):
        found.append(
            "SECURITY DEFINER: the function runs with its owner's privileges whenever it "
            "is called"
        )
    for body in statement.bodies:
        flagged = sorted({m.group(1).upper() for m in _BODY_FLAGS.finditer(body)})
        if flagged:
            found.append(
                "code inside it mentions " + ", ".join(flagged) + " (dynamic SQL and "
                "privilege changes in a body are not checked by this server)"
            )
    if w[0] == "DROP" and w[1:2] and w[1] in ("TABLE", "SCHEMA", "VIEW", "MATERIALIZED", "TYPE"):
        found.append("destructive: drops an object and everything in it")
    if w[0] == "ALTER" and "DROP" in w and "COLUMN" in w:
        found.append("destructive: drops a column and its data")
    if _pairs(w, "DISABLE", "ROW"):
        found.append("disables row level security")
    unscoped = parsed is not None and parsed.kind in (StatementKind.UPDATE, StatementKind.DELETE)
    if unscoped and parsed is not None and "WHERE" not in w:
        found.append(f"{parsed.kind.value.upper()} without WHERE affects every row")
    return found


# --- the lexer ---------------------------------------------------------------------------


class _Lexer:
    """Splits SQL on top-level semicolons, tracking what is and is not code."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.statements: list[MigrationStatement] = []
        self._reset(0)

    def _reset(self, start: int) -> None:
        self.start = start
        self.first: int | None = None  # offset of the statement's first significant char
        self.words_src: list[str] = []  # code with strings/names/bodies/comments blanked
        self.code_src: list[str] = []  # code with bodies/comments blanked only
        self.bodies: list[str] = []

    def _emit(self, end: int) -> None:
        if self.first is not None:
            sql = self.text[self.first : end].rstrip()
            words = tuple(m.group(0).upper() for m in _WORD.finditer("".join(self.words_src)))
            self.statements.append(
                MigrationStatement(
                    index=len(self.statements) + 1,
                    line=self.text.count("\n", 0, self.first) + 1,
                    sql=sql,
                    words=words,
                    code="".join(self.code_src),
                    bodies=tuple(self.bodies),
                )
            )
        self._reset(end + 1)

    def _mark(self, i: int) -> None:
        if self.first is None:
            self.first = i

    def run(self) -> list[MigrationStatement]:
        text, n, i = self.text, len(self.text), 0
        while i < n:
            c = text[i]
            if c == "-" and text.startswith("--", i):
                end = text.find("\n", i)
                i = n if end == -1 else end
                self.words_src.append(" ")
                self.code_src.append(" ")
                continue
            if c == "/" and text.startswith("/*", i):
                depth, j = 1, i + 2
                while depth and j < n:
                    if text.startswith("/*", j):
                        depth, j = depth + 1, j + 2
                    elif text.startswith("*/", j):
                        depth, j = depth - 1, j + 2
                    else:
                        j += 1
                if depth:
                    raise MigrationSplitError(
                        f"a /* comment starting on line {text.count(chr(10), 0, i) + 1} "
                        "is never closed"
                    )
                i = j
                self.words_src.append(" ")
                self.code_src.append(" ")
                continue
            if c == "'":
                self._mark(i)
                escaped = (
                    i > 0
                    and text[i - 1] in "eE"
                    and (i < 2 or not _IDENT_CHAR.match(text[i - 2]))
                )
                j = i + 1
                while True:
                    if j >= n:
                        raise MigrationSplitError(
                            f"a string starting on line {text.count(chr(10), 0, i) + 1} is "
                            "never closed"
                        )
                    if escaped and text[j] == "\\":
                        j += 2
                        continue
                    if text[j] == "'":
                        if j + 1 < n and text[j + 1] == "'":
                            j += 2
                            continue
                        break
                    j += 1
                self.words_src.append(" '' ")
                self.code_src.append(text[i : j + 1])
                i = j + 1
                continue
            if c == '"':
                self._mark(i)
                j = i + 1
                while True:
                    if j >= n:
                        raise MigrationSplitError(
                            f"a quoted name starting on line {text.count(chr(10), 0, i) + 1} "
                            "is never closed"
                        )
                    if text[j] == '"':
                        if j + 1 < n and text[j + 1] == '"':
                            j += 2
                            continue
                        break
                    j += 1
                self.words_src.append(' "" ')
                self.code_src.append(text[i : j + 1])
                i = j + 1
                continue
            if c == "$" and (i == 0 or not _IDENT_CHAR.match(text[i - 1])):
                tag = _DOLLAR_TAG.match(text, i)
                if tag is not None:
                    self._mark(i)
                    close = text.find(tag.group(0), tag.end())
                    if close == -1:
                        raise MigrationSplitError(
                            f"a {tag.group(0)} quoted body starting on line "
                            f"{text.count(chr(10), 0, i) + 1} is never closed"
                        )
                    self.bodies.append(text[tag.end() : close])
                    self.words_src.append(" $$ ")
                    self.code_src.append(" $$ ")
                    i = close + len(tag.group(0))
                    continue
            if c == ";":
                self._emit(i)
                i += 1
                continue
            if not c.isspace():
                self._mark(i)
            self.words_src.append(c)
            self.code_src.append(c)
            i += 1
        self._emit(n)
        return self.statements


def split_statements(text: str) -> list[MigrationStatement]:
    """Top-level statements, in order. Comments-only fragments are dropped."""
    return _Lexer(text).run()
