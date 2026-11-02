"""Reviewed migrations: the splitter and the floor no approval lifts.

The splitter decides where one statement ends, and so what the floor sees: a semicolon
it misreads inside a string or a function body would let a refused statement hide inside
an allowed one. The floor is what an administrator's approval cannot override.
"""

from __future__ import annotations

import pytest

from app.exceptions import PostgresMCPError
from app.sql.migration import (
    MAX_MIGRATION_STATEMENTS,
    plan_migration,
    split_statements,
    sql_sha256,
)
from app.sql.policy import SqlPolicy

pytestmark = pytest.mark.security

POLICY = SqlPolicy(
    read_only=False,
    allow_dml=True,
    allow_ddl=True,
    allowed_schemas=("public",),
    platform_managed=True,
    reserved_schemas=("mcp_backups",),
)

SUPABASE_STYLE = """\
-- 20261102_alert_digest.sql
create table if not exists public.alert_digest (
  id bigint generated always as identity primary key,
  body text not null default E'it''s; a \\\\ backslash'
);
alter table public.alert_digest enable row level security;
create policy "digest: read own" on public.alert_digest
  for select to authenticated using (true);
create or replace function public.touch_digest() returns trigger
language plpgsql security definer set search_path = public as $fn$
begin
  new.body := new.body || ';';  -- a semicolon in a body
  return new;
end
$fn$;
create trigger touch before insert on public.alert_digest
  for each row execute function public.touch_digest();
/* a /* nested; */ comment */
do $$ begin raise notice 'done;'; end $$;
notify pgrst, 'reload schema';
"""


def refuse(sql: str) -> str:
    with pytest.raises(PostgresMCPError) as excinfo:
        plan_migration(sql, POLICY)
    return excinfo.value.message


# --- splitting ---------------------------------------------------------------------------


def test_a_real_migration_splits_where_postgres_would() -> None:
    statements = split_statements(SUPABASE_STYLE)
    assert [s.summary for s in statements] == [
        "create table if not",
        "alter table public alert_digest",
        "create policy on public",
        "create or replace function",
        "create trigger touch before",
        "do",
        "notify pgrst",
    ]
    assert statements[0].line == 2  # the leading comment is not part of the statement
    assert statements[3].bodies and "';'" in statements[3].bodies[0]


def test_the_whole_file_is_accepted_with_warnings_for_the_reviewer() -> None:
    plan = plan_migration(SUPABASE_STYLE, POLICY)
    assert len(plan.statements) == 7
    assert plan.sha256 == sql_sha256(SUPABASE_STYLE)
    joined = " ".join(plan.warnings)
    assert "SECURITY DEFINER" in joined
    assert "DO block" in joined


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("select 'a;b'; select 2", 2),
        ('create table "odd;name" (a int); select 1', 2),
        ("select $tag$ ; $$ ; $tag$; select 1", 2),
        ("select 1 -- trailing; comment\n; select 2", 2),
        ("select E'\\'; still a string'; select 2", 2),
        ("/* only a comment; */", 0),
        ("select $1::int", 1),  # a parameter, not a dollar quote
    ],
)
def test_semicolons_inside_quotes_bodies_and_comments_do_not_split(text: str, count: int) -> None:
    assert len(split_statements(text)) == count


@pytest.mark.parametrize(
    "text",
    ["select 'never closed", 'select "never closed', "select $x$ never closed", "/* never closed"],
)
def test_unterminated_text_is_refused_rather_than_guessed(text: str) -> None:
    with pytest.raises(PostgresMCPError) as excinfo:
        plan_migration(text, POLICY)
    assert excinfo.value.code == "invalid_sql"


# --- the floor ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        # permissions, roles, system, default privileges, ownership
        "grant select on public.alert_digest to anon",
        "revoke all on schema public from public",
        "create role reporter login",
        "alter user authenticator password 'x'",
        "drop role anon",
        "create user mapping for current_user server s",
        "alter system set fsync = off",
        "alter default privileges in schema public grant select on tables to anon",
        "alter table public.t owner to postgres",
        "alter function public.f() owner to postgres",
        "reassign owned by anon to postgres",
        "drop owned by anon",
        # identity and session
        "set role postgres",
        "set session authorization postgres",
        "set local role postgres",
        "reset all",
        "set statement_timeout = 0",
        "set default_transaction_read_only = off",
        # transaction control: the server owns the transaction
        "begin",
        "start transaction",
        "commit",
        "rollback",
        "savepoint a",
        # outside the database
        "copy public.t from '/etc/passwd'",
        "copy public.t to program 'curl evil'",
        "create extension dblink",
        "create extension if not exists postgres_fdw",
        'create extension "file_fdw"',
        "create language plpython3u",
        "create function public.f() returns int language plpython3u as $$ return 1 $$",
        "create function public.f() returns int language c as 'lib', 'sym'",
        "do $$ import os $$ language plpython3u",
        "create database other",
        "create tablespace t location '/tmp'",
        "load 'auto_explain'",
        # not migration steps
        "truncate public.t",
        "vacuum public.t",
        "create index concurrently i on public.t (a)",
        "\\connect other",
        # the managed backup schema, even inside a body
        "select * from mcp_backups.backup_registry",
        "create function public.f() returns void language sql as $$ delete from mcp_backups.x $$",
        # outside the connection's schemas, where the statement can be analysed
        "drop table auth.users",
        "create schema reporting",
        "insert into pg_catalog.pg_class default values",
        "select pg_read_file('/etc/passwd')",
    ],
)
def test_the_floor_holds_whatever_is_approved(sql: str) -> None:
    refuse(sql)


def test_one_refused_statement_refuses_the_whole_file_and_names_every_problem() -> None:
    message = refuse(
        "create table public.ok (a int);\n"
        "grant select on public.ok to anon;\n"
        "create index concurrently i on public.ok (a);\n"
    )
    assert "statement 2 (line 2" in message
    assert "statement 3 (line 3" in message
    assert "statement 1 " not in message


@pytest.mark.parametrize(
    "sql",
    [
        "set search_path = public, extensions",
        "set local check_function_bodies = false",
        "set constraints all deferred",
        "create extension if not exists pgcrypto",
        "alter type public.status add value 'late'",
        "alter function public.f() security definer",
        "comment on table public.alert_digest is 'Daily digests'",
        "create policy p on public.t for all to authenticated using (auth.uid() = owner)",
        "refresh materialized view public.mv",
        "lock table public.t in share mode",
        "select set_config('search_path', '', true)",
    ],
)
def test_ordinary_migration_statements_are_accepted(sql: str) -> None:
    plan_migration(sql, POLICY)


@pytest.mark.parametrize(
    ("sql", "warning"),
    [
        ("do $$ begin execute 'grant all on public.t to anon'; end $$", "EXECUTE, GRANT"),
        ("drop table public.t", "destructive"),
        ("alter table public.t drop column a", "destructive"),
        ("delete from public.t", "without WHERE"),
        ("alter table public.t disable row level security", "disables row level security"),
    ],
)
def test_what_the_floor_cannot_see_is_flagged_for_the_reviewer(sql: str, warning: str) -> None:
    assert warning in " ".join(plan_migration(sql, POLICY).warnings)


def test_size_limits() -> None:
    with pytest.raises(PostgresMCPError):
        plan_migration("select 1;" * (MAX_MIGRATION_STATEMENTS + 1), POLICY)
    with pytest.raises(PostgresMCPError):
        plan_migration("   \n-- nothing\n", POLICY)
