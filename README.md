# Brandlocus PostgreSQL MCP Server

A production-grade, self-hosted **PostgreSQL MCP server** supporting both **Brandlocus Multi-Tenant Mode** (dynamic per-developer database connection routing via the Next.js control plane) and **Standalone Mode** (single target database).

It gives AI agents a safe, structured way to explore and query PostgreSQL databases over the Model Context Protocol — with every safety property enforced server-side.

```
MCP client (Claude/Cursor/Windsurf)
         │  Bearer Token (bl_live_dev_...)
         ▼
┌────────────────────────────────────────────────────────┐
│ postgre_mcp Data Plane                                │
│ 1. Dynamic Token Verification (Neon DB + LRU Cache)    │
│ 2. AES-256-GCM DSN Decryption                          │
│ 3. Per-Request ContextVar DB Resolution                │
│ 4. SQL Policy & AST Validation (sqlglot)               │
│ 5. Dynamic AsyncPG Connection Pool (15m Idle Eviction) │
└────────────────────────────────────────────────────────┘
         │
         ▼
Target PostgreSQL Database(s) (Dynamic per developer)
```

- **Dual Operating Modes**: Brandlocus Multi-Tenant (Next.js control plane + Neon) or Standalone (single DSN).
- **32 tools** for schema introspection, querying, query analysis, CRUD, safe multi-statement writes with managed backups, and diagnostics; 35 with [reviewed migrations](#reviewed-migrations).
- **Read-only by default**, enforced in four independent layers.
- **Streamable HTTP** transport at `/mcp`, compatible with Claude Desktop, Cursor, Windsurf, VS Code / Cline.
- **Dynamic & Bearer-token auth**: SHA-256 hashed developer tokens or static secrets.
- **Output bounded** by rows **and** bytes, protecting LLM context windows.
- Structured JSON logging with secret redaction, health endpoints, graceful shutdown.

> 📖 **New here?** Check out the comprehensive **[Getting Started Guide](./STARTING_GUIDE.md)** for a complete walkthrough of initial setup, admin bootstrapping, developer logins, and AI client configuration.

---

## Table of contents

- [Brandlocus Multi-Tenant Mode](#brandlocus-multi-tenant-mode)
- [Quick start (local standalone)](#quick-start-local-standalone)
- [Deploy with Dockploy](#deploy-with-dockploy)
- [Connecting an MCP client](#connecting-an-mcp-client)
- [The tools](#the-tools)
- [Security model](#security-model)
- [Configuration reference](#configuration-reference)
- [Operations](#operations)
- [Development](#development)
- [Architecture](#architecture)
- [Known limits](#known-limits)

---

## Brandlocus Multi-Tenant Mode

When used as part of the **Brandlocus Postgre MCP Platform**, `postgre_mcp` acts as the high-performance data plane while `brandlocus-web` serves as the admin and developer control plane.

### How it works:
1. **Admin configures connections**: Admin logs into `brandlocus-web` (at `/admin`) and enters target PostgreSQL connection strings. They are encrypted with AES-256-GCM before saving in the Neon platform database.
2. **Admin provisions developers**: Admin creates developer accounts and grants access to specific databases.
3. **Developers generate tokens**: Developers log in (at `/sign-in`) and generate bearer tokens (`bl_live_dev_...`).
4. **Data plane verifies & routes**: When an AI client sends a query to `postgre_mcp/mcp` with `Authorization: Bearer bl_live_dev_...`:
   - `postgre_mcp` hashes the token with SHA-256 and queries the Neon platform database (`PLATFORM_DATABASE_URL`).
   - Verifies token validity, expiry, and developer database permissions.
   - Decrypts the target database DSN using `ENCRYPTION_MASTER_KEY`.
   - Acquires or creates an asyncpg connection pool for that specific database using `MultiTenantDatabaseManager`.
   - Pools idle for >15 minutes are automatically evicted to conserve server resources.

### Per-connection permissions

A developer token's permissions come from its database connection in the dashboard, not
from this server's environment. `READ_ONLY`, `ALLOW_DDL`, `ENABLE_DANGEROUS_TOOLS` and
`ALLOWED_SCHEMAS` apply only to callers using a static `MCP_SECRET`.

| Dashboard setting | Server equivalent | Allows |
|---|---|---|
| Access Mode: Read & Write | `READ_ONLY=false` | `INSERT` / `UPDATE` / `DELETE`, CRUD tools |
| Allow schema changes (DDL) | `ALLOW_DDL=true` | `CREATE` / `DROP`, and a fixed set of `ALTER` forms ([DDL](#ddl)). Needs Read & Write and Dangerous tools. |
| Dangerous tools | `ENABLE_DANGEROUS_TOOLS=true` | `analyze_query` (`EXPLAIN ANALYZE`) |
| Allowed Schemas | `ALLOWED_SCHEMAS` | Schema names only. Permission names are rejected. Also limits which schemas DDL may create or drop. |
| Max per-call timeout (ms) | `MAX_STATEMENT_TIMEOUT_MS` | The most a write call's `statement_timeout_ms` may ask for. Blank: no more than Statement Timeout. |
| API-exposed schemas | `API_EXPOSED_SCHEMAS` | Schemas an HTTP API (Supabase/PostgREST) serves; tables created there get row level security. Blank: detect. |
| Allow reviewed migrations | *(platform only)* | `propose_migration` / `apply_migration` / `list_migrations`: migration files an admin approves on the Migrations page ([Reviewed migrations](#reviewed-migrations)). Needs Read & Write. |
| Skip admin approval | *(platform only)* | With **Allow reviewed migrations** on: each proposed migration is approved at once, so the agent applies it with no admin step ([Skipping admin approval](#skipping-admin-approval)). Off by default. |

Changes reach the MCP server within a couple of seconds, with no restart. An agent can
call `database_info` to see the permissions in force for its token
(`server_policy.read_only`, `ddl_enabled`, `ddl`, `allowed_schemas`).

A client that is already connected learns about the change too:

- The server instructions sent at `initialize` are written for the caller's connection
  (its name, read-only or read-write, the exact DDL accepted), not for this server's
  environment.
- On the client's next request after an administrator changes the connection, the server
  sends `notifications/tools/list_changed`, so the client re-lists its tools and gains or
  loses `insert_rows` / `update_rows` / `delete_rows`. Clients on protocol 2026-07-28
  receive it on their `subscriptions/listen` stream instead.

The instructions themselves cannot be re-sent within a session, so they say that
permissions can change and that `database_info` is authoritative.

If a connection's Allowed Schemas was saved with a setting name in it (for example
`public ENABLE_DANGEROUS_TOOLS ALLOW_DDL`), the server ignores the setting names, logs
`allowed_schemas_contains_settings`, and grants nothing from them. Edit the connection
to clean the list up and use the switches instead.

### Environment variables for Brandlocus mode:
```env
# Neon platform database containing platform_profiles, database_connections, developer_tokens
PLATFORM_DATABASE_URL=postgresql://user:password@ep-cool-project.us-east-1.aws.neon.tech/brandlocus_mcp?sslmode=require

# 32-byte hex AES-256 master key (must match brandlocus-web ENCRYPTION_MASTER_KEY)
ENCRYPTION_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

# Server binding
MCP_HOST=0.0.0.0
MCP_PORT=8000
MCP_PATH=/mcp
MCP_AUTH_ENABLED=true
```

---

## Quick start (local standalone)

You need Docker and an existing PostgreSQL database. PostgreSQL is **not** part of this
stack — nothing here can affect your data directory.

```bash
git clone <your-fork-url> postgres-mcp
cd postgres-mcp

cp .env.example .env
# Edit .env: set DATABASE_URL, and generate a real MCP_SECRET with
#   python -c "import secrets; print(secrets.token_urlsafe(48))"

docker compose up --build -d
```

Then:

```bash
curl localhost:8002/health
# {"status":"healthy","name":"postgres-mcp","version":"1.0.0",...}

curl localhost:8002/health/ready
# {"status":"ready",...,"read_only_guard_verified":true,"pools":{...}}
```

`/health/ready` reporting `read_only_guard_verified: true` means the server attempted a
write against your database at startup and PostgreSQL refused it. That is the read-only
guarantee proven against *your* deployment, not asserted.

The MCP endpoint is at `http://localhost:8002/mcp`. See
[Connecting an MCP client](#connecting-an-mcp-client).

### No Docker?

```bash
uv sync --extra dev
DATABASE_URL=postgresql://... MCP_SECRET=$(python -c "import secrets;print(secrets.token_urlsafe(48))") \
  uv run python -m app.main
```

---

## Deploy with Dockploy

This assumes PostgreSQL already exists somewhere reachable. No SSH, no manual `docker`
commands, and no files edited on the server.

### 1. Push the project to GitHub

```bash
git add .
git commit -m "Add postgres-mcp"
git push
```

`.env` is git-ignored. Secrets go in Dockploy, never in the repository.

### 2. Create a dedicated PostgreSQL role

Do this before deploying. It is the layer that holds even if every other control fails —
see [Security model](#security-model).

```sql
-- A role that can read, and nothing else.
CREATE ROLE mcp_readonly LOGIN PASSWORD 'use-a-long-random-password';

-- Let it see the database and the schemas you want exposed.
GRANT CONNECT ON DATABASE your_database TO mcp_readonly;
GRANT USAGE ON SCHEMA public TO mcp_readonly;

-- Read-only on existing tables...
GRANT SELECT ON ALL TABLES IN SCHEMA public TO mcp_readonly;
-- ...and on tables created later.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO mcp_readonly;

-- Explicitly deny the schema-creation right PUBLIC has by default in PostgreSQL < 15.
REVOKE CREATE ON SCHEMA public FROM mcp_readonly;

-- The server caps temp-file use per session, and only a superuser may set that cap
-- unless allowed to (PostgreSQL 15+). Without this the role is refused at connect.
GRANT SET ON PARAMETER temp_file_limit TO mcp_readonly;

-- Repeat GRANT USAGE / GRANT SELECT for each additional schema you want readable.
-- Do NOT grant on schemas holding credentials or personal data you don't want an agent
-- to read: this is the authoritative access control, not ALLOWED_SCHEMAS.
```

If you need writes, grant `INSERT, UPDATE, DELETE` on specific tables only — never
`ALL PRIVILEGES`, and never on tables the agent has no business changing.

### 3. Create the application in Dockploy

- **Create Application** → **Docker Compose**
- Connect your Git repository, select the branch
- Compose path: `docker-compose.yml`

### 4. Configure environment variables

In the application's **Environment** tab:

```env
DATABASE_URL=postgresql://mcp_readonly:the-password@your-db-host:5432/your_database
MCP_SECRET=<output of: python -c "import secrets; print(secrets.token_urlsafe(48))">

READ_ONLY=true
ALLOWED_SCHEMAS=public
LOG_LEVEL=INFO
```

`ALLOWED_SCHEMAS` is worth setting even on a read-only server. Without it, the server
will read any table the role can reach.

Leave `MCP_ALLOWED_HOSTS` **empty**. Dockploy's proxy sets `Host` to your public domain,
and enabling host validation without listing that domain makes the server answer
`HTTP 421` to everything.

### 5. Deploy

Dockploy builds the image and starts the container. Watch the deploy log — a
configuration mistake fails fast with a message naming the variable:

```
FATAL: Invalid configuration:
  - MCP_SECRET: each MCP_SECRET must be at least 32 characters (got 8)
```

### 6. Configure the domain

In the **Domains** tab:

- Host: `mcp.your-domain.com`
- Container port: `8000`
- Path: `/`

### 7. Enable HTTPS

Turn on **Certificate → Let's Encrypt**. Do not skip this: the bearer token is sent in a
request header, and over plain HTTP it is readable by anything on the path.

### 8. Verify

```bash
curl https://mcp.your-domain.com/health
curl https://mcp.your-domain.com/health/ready
```

`/health/ready` must report `"read_only_guard_verified": true`. If it reports
`read_only_guard_unverified`, your database connection is going through a pooler that is
dropping the read-only setting — see [PgBouncer](#pgbouncer-and-connection-poolers).

### 9. Confirm the endpoint is protected

```bash
curl -X POST https://mcp.your-domain.com/mcp
# {"error":"unauthorized",...}   ← 401. If this returns anything else, stop and check
#                                  MCP_AUTH_ENABLED.
```

### 10. Connect your MCP client

Point it at `https://mcp.your-domain.com/mcp` with the bearer token — see below.

---

## Connecting an MCP client

The endpoint speaks **Streamable HTTP** and authenticates with
`Authorization: Bearer <MCP_SECRET>`.

### Claude Code

```bash
claude mcp add --transport http postgres https://mcp.your-domain.com/mcp \
  --header "Authorization: Bearer YOUR_MCP_SECRET"
```

### Claude Desktop / Cursor / Windsurf

```json
{
  "mcpServers": {
    "postgres": {
      "type": "http",
      "url": "https://mcp.your-domain.com/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_MCP_SECRET"
      }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

Uses an input prompt so the token is not committed:

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "mcp-secret",
      "description": "postgres-mcp bearer token",
      "password": true
    }
  ],
  "servers": {
    "postgres": {
      "type": "http",
      "url": "https://mcp.your-domain.com/mcp",
      "headers": { "Authorization": "Bearer ${input:mcp-secret}" }
    }
  }
}
```

### Any Python client

```python
import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

async with httpx2.AsyncClient(
    headers={"Authorization": "Bearer YOUR_MCP_SECRET"}
) as http:
    transport = streamable_http_client("https://mcp.your-domain.com/mcp", http_client=http)
    async with Client(transport) as client:
        tools = await client.list_tools()
        result = await client.call_tool("list_schemas", {})
```

---

## The tools

24 tools on a read-only server; 32 when writes are enabled. The write tools are **not
registered at all** in read-only mode, so an agent never sees a capability the server
does not have.

### Schema introspection

| Tool | Purpose |
|---|---|
| `list_schemas` | Schemas, with table counts. Start here. |
| `list_tables` | Tables with row estimates and sizes |
| `describe_table` | **Everything about one table in one call** — columns, types, keys, indexes, constraints |
| `list_columns` | Columns with types, nullability, defaults |
| `list_indexes` | Indexes with definitions (partial and expression indexes rendered correctly) |
| `list_constraints` | Primary keys, unique, check, exclusion, foreign keys |
| `list_foreign_keys` | Relationships with both sides resolved and `ON DELETE`/`ON UPDATE` actions |
| `list_views` | Views **and** materialized views, flagged by kind |
| `list_functions` | User-defined functions (extension-owned ones excluded) |
| `list_triggers` | User triggers (internal FK triggers excluded) |

Prefer `describe_table` — it costs one round trip instead of six, and round trips
dominate an agent loop.

### Data access

| Tool | Purpose |
|---|---|
| `read_table` | Paginated rows from one table. No SQL needed. |
| `query_table` | The same, plus structured filters. Still no SQL. |
| `execute_sql` | Arbitrary SQL, for joins, aggregates and window functions |
| `count_rows` | Exact count, optionally filtered |

### Query analysis

| Tool | Purpose |
|---|---|
| `explain_query` | Query plan **without running the query** |
| `analyze_query` | Plan with real timings — **executes the query**; gated behind `ENABLE_DANGEROUS_TOOLS` |

Both return a flattened node list plus derived findings ("Sequential scan on orders with
a filter; an index on the filtered columns would avoid reading every row"), so an agent
can answer *why is this query slow?* rather than being handed a raw plan tree.

### CRUD (only when `READ_ONLY=false`)

| Tool | Purpose |
|---|---|
| `insert_rows` | Insert rows, one atomic statement, with `RETURNING` |
| `update_rows` | Update matching rows — **requires filters** unless `all_rows=true` |
| `delete_rows` | Delete matching rows — **requires filters** unless `all_rows=true`. Optional `backup`, `dry_run`, `batch_size` / `max_batches` ([Safe writes](#safe-writes)) |

Structured arguments only. Values are always bound parameters; identifiers are validated
against `pg_catalog` and then quoted. There is no argument through which caller text
becomes SQL syntax. Every write tool, and `execute_sql` for writes, accepts an optional
`statement_timeout_ms` (see [Safe writes](#safe-writes)).

### Safe writes (only when `READ_ONLY=false`)

| Tool | Purpose |
|---|---|
| `execute_transaction` | Several statements, all or nothing. `dry_run=true` executes them, reports per-statement counts, a `RETURNING` sample, triggers that fire and FK cascades, then rolls back |
| `backup_rows` | Copy rows matching filters into a private, server-managed backup |
| `backup_query` | Copy the result of a SELECT (e.g. dependants via a subquery) into a backup |
| `list_backups` | Managed backups, newest first, with row counts and dependants |
| `restore_backup` | Put a backup's rows back, parents before dependants; `dry_run` names the triggers restoring fires |

See [Safe writes](#safe-writes) for how they behave.

### Reviewed migrations (Brandlocus mode, when the connection allows them)

| Tool | Purpose |
|---|---|
| `propose_migration` | Submit a migration file. Checked, dry-run against the database, stored for an administrator's review, or approved at once where the connection skips review |
| `apply_migration` | Run an approved migration exactly as approved, in one transaction |
| `list_migrations` | This connection's migrations and their review status |

Listed only for connections with **Allow reviewed migrations** on. See
[Reviewed migrations](#reviewed-migrations).

### Metadata and diagnostics

| Tool | Purpose |
|---|---|
| `database_info` | Database identity and size; the caller's policy in force now (read-only, the exact DDL accepted, allowed schemas, limits); each pool's read-only mode |
| `postgres_version` | Version as text and as a comparable integer |
| `list_extensions` | Installed extensions, flagging outdated ones |
| `list_enum_types` | Enum labels in declaration order |
| `database_health` | Cache hit ratio, rollbacks, deadlocks, temp files, with findings |
| `connection_stats` | Connections by state, slot usage, and this server's own pool |
| `table_stats` | Access patterns, dead-tuple ratios, sizes, vacuum times |
| `index_stats` | Index usage, flagging never-scanned indexes |

---

## Safe writes

For work like "delete 13,700 old rows and their 46,000 dependants, with a backup first":
preview it, commit the same plan, and keep a copy you can put back.

### Transactions and dry runs

`execute_transaction(statements, dry_run)` runs a list of statements (up to 50) in one
transaction on the write pool. Every statement passes the SQL guard before any of them
runs, so a refused statement fails the whole call with nothing executed. A statement that
fails while running rolls back everything before it; the error names it
(`failed_statement`, `rolled_back: true`).

With `dry_run=true` the statements really execute — so counts are exact, constraints are
checked and triggers run — and then the transaction is rolled back. The response gives,
per statement: `affected_rows`, up to `max_rows_per_statement` rows of a `SELECT` or
`RETURNING` (counts stay exact; `RETURNING` rows are streamed, not held), the triggers
that fire, and for deletes the foreign keys that cascade, set NULL or block. Commit the
same list afterwards. Triggers' effects inside the database are rolled back with
everything else; anything a trigger does outside it (an outbound connection) is not.

Transaction control (`BEGIN`, `COMMIT`, `SAVEPOINT`, …) is refused inside the list.

### Managed backups

Backups live in a schema the server creates and locks down (`MANAGED_BACKUP_SCHEMA`,
default `mcp_backups`):

- all privileges revoked from `PUBLIC` and, where they exist, `anon`, `authenticated` and
  `service_role`; row level security on for every table — so even if an API were later
  pointed at the schema it would serve nothing;
- a `backup_registry` table records each backup's source, row count, origin, who took it
  and the filters used;
- agent SQL cannot reference the schema at all, whatever `ALLOWED_SCHEMAS` says; only
  these tools reach it. The server performs the `REVOKE` and `ENABLE ROW LEVEL SECURITY`
  itself, so agents never need either.

| How | Backs up |
|---|---|
| `backup_rows(schema, table, filters)` | Rows matching structured filters |
| `backup_query(sql, restore_into_schema, restore_into_table)` | The result of a SELECT, for rows filters cannot describe |
| `delete_rows(…, backup=true)` | The rows it deletes **and** every row an `ON DELETE CASCADE` removes with them, in the same transaction as the delete |

Each returns the backup's name, `restore_backup(name='…')`, and `restore_sql`: the
`INSERT … SELECT` statements a person can run instead (for example in Supabase Studio).
`restore_backup` restores parents before dependants, skips generated columns, keeps
`GENERATED ALWAYS` identity values (`OVERRIDING SYSTEM VALUE`), and with
`skip_conflicts=true` skips rows whose key exists again. Its dry run lists the triggers
restoring will fire — restoring 13,000 rows into a table with an `AFTER INSERT`
notification fan-out sends 13,000 notifications.

`delete_rows(backup=true)` locks the rows it will delete (`SELECT … FOR UPDATE`), copies
them and their cascade dependants, then deletes exactly those rows by `ctid`: the backup
holds precisely what was deleted. It refuses cascades it cannot copy exactly — a table
reached by two paths, a self-reference, more than three levels — and says to use
`backup_query` and `execute_transaction` instead. `ON DELETE SET NULL` dependants are
reported under `not_backed_up`: their rows survive with a changed reference.

Backups need a writable connection, not the schema-changes switch: the server, not the
agent, creates the backup tables. The data-moving statements (copy, delete, restore) also
pass the SQL guard under the caller's policy.

### Large deletes

`delete_rows(batch_size=N)` deletes N rows per transaction until done or about a minute
has passed, then reports `complete: false` and how far it got; calling again continues.
`max_batches` stops sooner. Batches are not atomic with each other — use
`execute_transaction` when the whole delete must be one transaction. `dry_run` covers
every matching row in one rolled-back transaction.

### Timeouts

Write tools, and `execute_sql` for a write, accept `statement_timeout_ms`. It applies to
that call's transaction only and may not exceed the connection's maximum
(`MAX_STATEMENT_TIMEOUT_MS`, or the dashboard's **Max per-call timeout**); an unset
maximum means a call may shorten the timeout but not extend it. A request above the
maximum is refused (`invalid_argument`) rather than silently clamped. Reads always use
the default: a long read holds back `VACUUM`. `database_info` reports the maximum.

### Supabase and other HTTP APIs

On Supabase, PostgREST serves the schemas in `pgrst.db_schemas` (including `public`) to
the `anon` and `authenticated` roles, and default privileges grant those roles every new
table there — with row level security off. A table an agent creates in `public` is
readable through the public API key until someone enables RLS.

So when a `CREATE TABLE` (including `CREATE TABLE … AS` and `LIKE`) lands in an
API-exposed schema, the server enables row level security on it **in the same
transaction**, before the table is ever committed, and the response says so under
`api_exposure` with the API roles' privileges. A `CREATE TABLE IF NOT EXISTS` that
matched an existing table leaves it alone. Views and materialized views cannot carry RLS
and return rows with their owner's privileges, so creating one there is a warning, as is
`DISABLE ROW LEVEL SECURITY` on a table the API roles can read.

Exposed schemas come from, in order: the connection's **API-exposed schemas** setting
(`API_EXPOSED_SCHEMAS`), `pgrst.db_schemas` set on the `authenticator` role, or — when
`anon`/`authenticated` exist but PostgREST is configured by environment, as on
self-hosted Supabase — Supabase's default `public, storage, graphql_public`.
`database_info` shows which applies (`server_policy.api_exposure`).

### Audit

Every write tool is audited with its outcome and row count (see [Logging](#logging)). In
Brandlocus mode `mcp_audit_logs.details` also records dry run or commit, per-statement
counts, batches, and the backup name; `sql_fingerprint` starts with `DRY RUN:` or
`COMMIT:` for transactions.

---

## Reviewed migrations

The SQL guard refuses what it cannot analyse: function bodies, policies, `DO` blocks,
extensions — what real migration files are made of. Reviewed migrations are the one path
for those, and the control is a person, unless the connection
[skips admin approval](#skipping-admin-approval). Brandlocus mode only; per connection, behind the
**Allow reviewed migrations** switch (which needs Read & Write).

1. **Propose.** `propose_migration(name, sql)` splits the file into statements with a
   lexer that understands quotes, `$$` bodies and nested comments, checks every top-level
   statement against the floor below, then **dry-runs the whole file** against the
   database (executes, rolls back). Only a file that applies cleanly is stored, in the
   platform database's `mcp_migrations`, bound to the SHA-256 of its exact text. The
   response gives the migration id, the dry-run report and warnings.
2. **Review.** An administrator opens **Migrations** in the dashboard, reads the SQL, the
   server's warnings and the dry-run report, and approves or rejects. Approving sends the
   hash of the text on screen; it only succeeds while the stored text still has it.
3. **Apply.** `apply_migration(migration_id)` claims the migration — approved, its stored
   text still hashing to the approved hash, not already claimed — re-checks it against
   the floor and the connection's current schemas, and runs every statement in **one
   transaction** on the write pool. A failure rolls everything back. The outcome
   (`applied` or `failed`, with the failing statement and SQLSTATE, never the raw message)
   is recorded and shown in the dashboard.

Statements are sent one at a time over the extended protocol, so the file never reaches
`conn.execute()`. New tables in [API-exposed schemas](#supabase-and-other-http-apis) get
row level security as with any other DDL; a later statement in the same file can turn it
off again.

**The floor — refused even when approved:** `GRANT`, `REVOKE`; creating, altering or
dropping roles and users (and user mappings); `ALTER SYSTEM`; `ALTER DEFAULT PRIVILEGES`;
`OWNER TO`, `REASSIGN OWNED`, `DROP OWNED`; `CREATE`/`ALTER`/`DROP DATABASE` or
`TABLESPACE`; `COPY`; `TRUNCATE`; `SET ROLE`, `SET SESSION AUTHORIZATION`, `RESET`, and
`SET` of anything but a short safe list (`search_path`, `check_function_bodies`,
`client_min_messages`, …; timeouts come from `statement_timeout_ms`); transaction
control; `VACUUM`, `REINDEX`, `CLUSTER`, `LISTEN`, `LOAD`; anything `CONCURRENTLY` (it
cannot run in a transaction); `CREATE LANGUAGE`; functions or `DO` blocks in untrusted
languages (`c`, `plpython3u`, `plperlu`, …); extensions that reach outside the database
(`dblink`, `postgres_fdw`, `file_fdw`, `adminpack`, untrusted languages); psql
meta-commands; any mention of the managed backup schema. Statements sqlglot can parse
also keep the connection's schema allow-list and the function deny-list.

**Warnings for the reviewer** — what the floor cannot see into: `DO` blocks;
`SECURITY DEFINER` functions; bodies that mention `EXECUTE`, `GRANT`, `REVOKE`,
`ALTER ROLE`, `SET ROLE`, `COPY`, `dblink` or file functions; drops of tables, schemas,
views, types and columns; `UPDATE`/`DELETE` without `WHERE`; `DISABLE ROW LEVEL
SECURITY`.

Applied migrations are not written to a migration tool's own history (for example
Supabase's `supabase_migrations.schema_migrations`); keep the file in your repository too.

### Skipping admin approval

A connection with **Skip admin approval** on (it needs **Allow reviewed migrations**, so
Read & Write too) leaves out step 2. `propose_migration` still checks the floor and
dry-runs the file, then stores it as `approved`, bound to the hash of its own text, with
no reviewer and the note *Auto-approved: this connection skips admin review*. Its
response says so, and the agent calls `apply_migration` straight away. Apply is
unchanged: once, in one transaction, re-checked, recorded. The migration still appears on
the Migrations page, where an admin can reject it until it is applied. Migrations
proposed before the switch was turned on stay pending until approved.

---

## Security model

**The model is untrusted input.** Nothing here relies on the agent cooperating.

### Four independent layers

Each holds if the others fail.

**1. Configuration.** `READ_ONLY=true` is the default. Write tools are not registered,
so they do not appear in `tools/list`. (Honesty and UX — not itself a security control.)

**2. SQL classification.** Submitted SQL is parsed into an AST with
[sqlglot](https://github.com/tobymao/sqlglot) and checked against an **allow-list**, not
a deny-list — a deny-list is only as complete as its enumeration, and an allow-list is
wrong in the safe direction. The whole tree is walked, not just the root node, because
several statements present a benign `SELECT` while writing underneath:

```sql
WITH x AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM x  -- refused
SELECT id INTO archive FROM users                                  -- refused
CREATE TABLE t AS SELECT * FROM users                              -- refused
```

Also refused: chained statements (`SELECT 1; DROP TABLE users`), `TRUNCATE`, `COPY`
(including `COPY … PROGRAM`), `GRANT`/`REVOKE`, `SET`/`RESET`/`DISCARD` (these could
switch off the read-only guard), `VACUUM`, `REINDEX`, `ALTER SYSTEM`, `DO`, `CALL`,
`LISTEN`, `PREPARE`, and `SELECT … FOR UPDATE`. Anything sqlglot **cannot** parse is
refused — a parser gap must fail closed, not open. The one exception is the four
`ALTER TABLE` forms below that sqlglot does not model; they are recognised by an exact
token grammar that accepts one action and nothing else.

Side-effecting functions are refused separately, because a PostgreSQL read-only
transaction does *not* block them: `pg_terminate_backend`, `pg_read_file`, `lo_import`,
`nextval`, `setval`, `dblink_exec`, `pg_sleep` and others.

#### DDL

Schema changes need Read & Write, `ALLOW_DDL` and `ENABLE_DANGEROUS_TOOLS` (or the
connection's switches). Even then the accepted forms are an allow-list, and
`database_info` and the server instructions are generated from the same list:

| Accepted | Notes |
|---|---|
| `CREATE` / `DROP` of tables, views, indexes, sequences, types | Schema-qualified names must be in `ALLOWED_SCHEMAS` |
| `CREATE SCHEMA` / `DROP SCHEMA` | Only for a schema already in `ALLOWED_SCHEMAS` (any non-system schema when the list is empty) |
| `ALTER TABLE … ENABLE` / `DISABLE ROW LEVEL SECURITY` | |
| `ALTER TABLE … ADD` / `DROP COLUMN`, `ADD` / `DROP CONSTRAINT` | |
| `ALTER TABLE … ENABLE` / `DISABLE TRIGGER <name>` / `USER` | `ALL` is refused: it includes the triggers that enforce foreign keys |
| `ALTER TABLE … ALTER COLUMN …`, `RENAME [COLUMN] … TO …`; `ALTER VIEW` / `INDEX … RENAME TO` | |

Never permitted, whatever is enabled: `GRANT`, `REVOKE`, `CREATE`/`ALTER`/`DROP ROLE`,
`ALTER SYSTEM`, `ALTER DEFAULT PRIVILEGES`, `OWNER TO`, `CREATE`/`DROP DATABASE`, and other
`ALTER` forms (`SET SCHEMA`, `SET UNLOGGED`, `SET (…)`, `FORCE ROW LEVEL SECURITY`, …).
One action per `ALTER` statement.

`CREATE SCHEMA` outside the allow-list is refused rather than letting the list grow: a
schema the connection cannot use is useless to create, and `DROP SCHEMA` outside it would
delete schemas the agent cannot even read. To work in a new schema, add it to the
connection's Allowed Schemas first.

#### System catalogs

`pg_catalog` and `information_schema` are readable with `SELECT`, qualified or not and
whatever `ALLOWED_SCHEMAS` says: they hold metadata, and PostgreSQL filters
`information_schema` by the role's own privileges. They are never writable. Catalogs that
hold credentials or copies of user data are refused whether or not the name is qualified:
`pg_authid`, `pg_shadow`, `pg_statistic`, `pg_statistic_ext_data`, `pg_subscription`,
`pg_user_mapping(s)`, `pg_largeobject` and the configuration-file views. `pg_toast` stays
refused. (Earlier versions refused only the *qualified* spelling, so `pg_catalog.pg_class`
was blocked while `pg_class` — and `pg_authid` — went through.)

**3. PostgreSQL itself.** Every read runs on a pool with
`default_transaction_read_only=on`, inside a transaction opened `readonly=True`. When
writes are enabled there are **two pools**, and the read pool still carries the read-only
setting — so the SELECT path is structurally incapable of writing.

This is *verified, not assumed*. At startup the server attempts a write on the read pool
and requires SQLSTATE `25006`; each read transaction then re-checks
`transaction_read_only`. If either fails, `/health/ready` goes red rather than the server
quietly losing the control. (This exists because PgBouncer in transaction mode silently
drops untracked startup parameters — the guard would otherwise evaporate with no error.)
`database_info` reports read-only per pool (`pools.read.read_only`,
`pools.write.read_only`), since a single session value is always the read pool's.

Additionally, user SQL is **never** passed to asyncpg's `execute()`. Its own docstring
notes it "can execute many SQL commands at once", so `SELECT 1; DROP TABLE users` would
run both halves. Only `fetch`/`cursor`/`prepare` are used, which go through the extended
protocol and reject multi-statement input at the wire level — a second, independent
defence that does not depend on sqlglot's completeness.

**4. Database permissions.** A least-privilege role, as in
[step 2 of the deploy guide](#2-create-a-dedicated-postgresql-role). **This is the
authoritative layer.** Everything above is defence in depth around it.

### Resource limits

Read-only does not mean cheap. A cartesian join or `generate_series(1, 1e12)` is a
perfectly legal read that can saturate a production database, so:

- `statement_timeout` (default 15s) cancels runaway queries. Kept low deliberately: a
  long read-only transaction holds an `xmin` and blocks `VACUUM` from cleaning up rows.
- `temp_file_limit`, `work_mem` and `lock_timeout` bound disk, memory and lock waits.
- `idle_in_transaction_session_timeout` reaps a connection a dropped client left behind.
- `MAX_CONCURRENT_REQUESTS` caps simultaneous tool calls, so one client holding many
  sessions cannot drain the pool.

These are sent as startup parameters. Behind a transaction-mode pooler that is not enough
(see [PgBouncer](#pgbouncer-and-connection-poolers)), so in that mode every transaction
also sets them with `set_config(…, true)`; `temp_file_limit` is the exception, because only
a superuser may set it.

### Output limits

- `MAX_RESULT_ROWS` (1000), via a server-side cursor — a `SELECT` over ten million rows
  transfers ~1001, not ten million.
- `MAX_RESULT_BYTES` (1 MiB) and `MAX_CELL_CHARS` (4 KiB). Rows alone are the wrong unit:
  a single row can hold a gigabyte of `bytea` or `jsonb`.
- Truncation is always reported (`"truncated": true`, `"total_rows": "unknown"`, plus a
  note telling the agent to page or aggregate), so a partial result is never mistaken for
  a complete one.

### Authentication

`Authorization: Bearer <MCP_SECRET>`, compared with `hmac.compare_digest`. The middleware
guards the MCP path only, rejects before reading the request body, and logs a truncated
hash of a rejected token rather than the token. `MCP_SECRET` accepts a comma-separated
list, so rotation is: add the new secret → move clients over → remove the old one.

`/health` and `/health/ready` are unauthenticated by design (an orchestrator cannot
present a token), so their bodies are written as public documents: pool counters and
coarse reason codes, never a host, role or raw database error.

### Production checklist

- [ ] A dedicated PostgreSQL role with only the privileges needed
- [ ] `READ_ONLY=true` unless writes are genuinely required
- [ ] `ALLOWED_SCHEMAS` set to the schemas an agent should see
- [ ] `MCP_SECRET` long and random (48+ bytes), rotated periodically
- [ ] HTTPS enabled on the Dockploy domain
- [ ] PostgreSQL not reachable from the public internet; restrict it to the MCP host
- [ ] `DATABASE_SSL_MODE=verify-full` with a pinned CA if the database is remote
- [ ] `LOG_SQL=false` (the default) unless you accept query text in your logs
- [ ] Container port not published to the host — let Dockploy's proxy reach it internally
- [ ] Database resource usage monitored

---

## Configuration reference

Everything is configured by environment variable and validated at startup. See
[`.env.example`](.env.example) for the annotated version.

### Operational Mode Configuration

The server runs in one of two modes depending on which variables are provided:

#### Mode A: Brandlocus Multi-Tenant Platform Mode (Recommended)

| Variable | Description |
|---|---|
| `PLATFORM_DATABASE_URL` | Neon platform PostgreSQL DSN where user profiles, database connections, and tokens live. |
| `ENCRYPTION_MASTER_KEY` | 32-byte hex string (64 chars) matching `brandlocus-web` for AES-256-GCM DSN decryption. |

*In Brandlocus mode, clients authenticate using their developer bearer token (`bl_live_dev_...`). Target databases are dynamically resolved per request.*

#### Mode B: Standalone Single-Database Mode

| Variable | Description |
|---|---|
| `DATABASE_URL` | Target PostgreSQL libpq DSN. **Not** SQLAlchemy-style — drop any `+asyncpg` suffix. |
| `MCP_SECRET` | Static bearer token, min 32 chars. Comma-separate to rotate. |

### Safety

| Variable | Default | Description |
|---|---|---|
| `READ_ONLY` | `true` | `false` enables writes and the CRUD tools |
| `ALLOWED_SCHEMAS` | *(all non-system)* | Comma-separated schema allow-list. Schema names only: startup fails if a setting such as `ALLOW_DDL` is typed into it. |
| `ALLOW_DDL` | `false` | Permit DDL. Requires `ENABLE_DANGEROUS_TOOLS` too. |
| `ENABLE_DANGEROUS_TOOLS` | `false` | Enables `EXPLAIN ANALYZE` and, with `ALLOW_DDL`, DDL |
| `API_EXPOSED_SCHEMAS` | *(detect)* | Schemas an HTTP API serves; tables created there get row level security ([Supabase](#supabase-and-other-http-apis)) |
| `MANAGED_BACKUP_SCHEMA` | `mcp_backups` | Where managed backups are kept. Lower-case identifier, not `pg_*`; never reachable from agent SQL |

In Brandlocus mode these govern only `MCP_SECRET` callers; developer tokens use their
connection's settings (see [Per-connection permissions](#per-connection-permissions)).

### Transport

| Variable | Default | Description |
|---|---|---|
| `MCP_HOST` | `0.0.0.0` | Bind address. Must be `0.0.0.0` in a container. |
| `MCP_PORT` | `8000` | Bind port |
| `MCP_PATH` | `/mcp` | MCP endpoint path |
| `MCP_AUTH_ENABLED` | `true` | Never disable on a reachable network |
| `MCP_ALLOWED_HOSTS` | *(empty)* | Host allow-list. **Leave empty behind a proxy** or you get HTTP 421. |
| `MCP_ALLOWED_ORIGINS` | *(empty)* | Origin allow-list, for browser clients |
| `MCP_STATELESS_HTTP` | `false` | Drop session state so replicas need no sticky sessions |
| `MAX_CONCURRENT_REQUESTS` | `8` | Simultaneous tool calls. Must be ≤ pool max. |

### Database

| Variable | Default | Description |
|---|---|---|
| `DATABASE_POOL_MIN_SIZE` | `0` | `0` lets the container start before the database is up |
| `DATABASE_POOL_MAX_SIZE` | `10` | Maximum pooled connections (per pool) |
| `DATABASE_ACQUIRE_TIMEOUT_SECONDS` | `10` | Wait for a free connection |
| `DATABASE_SSL_MODE` | `prefer` | `disable`…`verify-full`. `require` encrypts but verifies nothing. |
| `DATABASE_SSL_ROOT_CERT` | *(empty)* | CA bundle path; required for `verify-ca`/`verify-full` |
| `PGBOUNCER_TRANSACTION_MODE` | `false` | Set when behind PgBouncer in transaction mode |

### Limits

| Variable | Default | Description |
|---|---|---|
| `STATEMENT_TIMEOUT_MS` | `15000` | Server-side cancel. Must be **below** `QUERY_TIMEOUT_SECONDS`. |
| `MAX_STATEMENT_TIMEOUT_MS` | *(= `STATEMENT_TIMEOUT_MS`)* | Most a write call's `statement_timeout_ms` may ask for; at least `STATEMENT_TIMEOUT_MS`. The client-side timeout extends with it. |
| `QUERY_TIMEOUT_SECONDS` | `30` | Client-side timeout |
| `LOCK_TIMEOUT_MS` | `5000` | Lock wait |
| `IDLE_IN_TRANSACTION_TIMEOUT_MS` | `60000` | Reap abandoned transactions |
| `TEMP_FILE_LIMIT_KB` | `1048576` | Temp-file cap per session |
| `WORK_MEM_KB` | `16384` | Sort/hash memory per operation |
| `MAX_RESULT_ROWS` | `1000` | Row cap |
| `MAX_RESULT_BYTES` | `1048576` | Total serialized size cap |
| `MAX_CELL_CHARS` | `4096` | Per-value cap |
| `MAX_QUERY_LENGTH` | `50000` | Longest accepted SQL |

### Observability

| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `INFO` | `DEBUG`…`CRITICAL` |
| `LOG_FORMAT` | `json` | `json` or `console` |
| `LOG_SQL` | `false` | Log SQL text. Off by default — SQL contains data. |
| `SHUTDOWN_GRACE_SECONDS` | `10` | Pool-close budget on SIGTERM |
| `READINESS_CACHE_SECONDS` | `5` | How long a readiness probe is cached |

---

## Operations

### Health endpoints

| Endpoint | Use | Touches the database? |
|---|---|---|
| `GET /health` | Docker/Dockploy healthcheck | **No** |
| `GET /health/ready` | Load balancer routing | Yes (cached ~5s) |

The split is deliberate. A container healthcheck decides whether to *restart* the
container, and restarting never fixes an unreachable database — so if liveness probed
PostgreSQL, a brief database outage would restart every replica and they would all
reconnect at once, turning a blip into a longer outage. Liveness answers only "is this
process working?"; readiness answers "should traffic come here?".

`/health/ready` reason codes: `starting`, `draining`, `database_unreachable`,
`read_only_guard_unverified`.

Readiness checks the startup pool, opened from `DATABASE_URL` (in multi-tenant mode,
`PLATFORM_DATABASE_URL` when `DATABASE_URL` is unset). Developer tokens use their own
per-connection pools, so in multi-tenant mode `/health/ready` can report
`database_unreachable` while token requests still work. A startup pool that cannot connect
is retried every 10 s. Its failure is logged as `database_connect_failed_will_retry` and
`database_reconnect_failed`, with `error` carrying the database's own message (for
SQLSTATE 28000, for example `no pg_hba.conf entry for host …` or `role … does not exist`).
An unchanged failure is repeated at most every 5 minutes. If the fallback is a Neon
`-pooler` URL, set `PGBOUNCER_TRANSACTION_MODE=true`: `docker-compose.yml` passes `false`
by default, which turns off the automatic pooler detection.

### Logging

JSON to stdout, one line per MCP request:

```json
{"event":"mcp_request","request_id":"a3f...","mcp_tool":"execute_sql",
 "duration_ms":12.4,"outcome":"success","level":"info","timestamp":"..."}
```

Tool *arguments* are never logged — they routinely contain SQL, and SQL routinely
contains data. A redaction processor scrubs secret values and sensitive keys from every
event as a backstop.

`outcome` is the tool call's real result: `success`, `policy_violation` (refused by the
SQL guard), `timeout` or `error`, with `error_code`. In Brandlocus mode the same outcome,
error code and row count go to the platform's `mcp_audit_logs`. (A failed tool call
reaches middleware as a result flagged `isError`, not as an exception; earlier versions
recorded every refusal and failure as a success with no row count.) For write tools the
`details` column holds dry run or commit, per-statement counts, batches and the backup
name; a control plane that has not added the column yet still receives every event,
without it.

### Errors

Every tool error is a JSON object:

```json
{"error": "schema_not_allowed", "message": "…what to do instead…", "retryable": false,
 "detail": "PostgreSQL's own message, when there is one"}
```

Branch on `error`, never on the message. `retryable` says whether repeating the
*identical* call can succeed: it is `true` only for `connection_failure`,
`pool_saturated`, `deadlock`, `serialization_failure` and `lock_timeout`. Everything else
is deterministic: change the request, or ask an administrator for a permission.
`protocol_error` (SQLSTATE 08P01) means the server and the database, or a pooler between
them, disagreed at the wire level; it is never caused by the SQL, so do not rewrite the
query.

### Graceful shutdown

On `SIGTERM`: readiness turns red first (so the proxy stops routing here) → uvicorn stops
accepting → in-flight queries finish → the pool closes within
`SHUTDOWN_GRACE_SECONDS` → exit 0.

Set `stop_grace_period` in Compose above `SHUTDOWN_GRACE_SECONDS + QUERY_TIMEOUT_SECONDS`
(the shipped file uses 45s).

### PgBouncer and connection poolers

Behind **PgBouncer in transaction pooling mode**, set:

```env
PGBOUNCER_TRANSACTION_MODE=true
```

Two things break otherwise. asyncpg's per-connection prepared-statement cache produces
intermittent `prepared statement "__asyncpg_stmt_N__" does not exist` errors, because a
logical connection maps to different backends over time. More seriously, PgBouncer does
not forward startup parameters that are not in `track_extra_parameters`, and
`default_transaction_read_only` is exactly such a parameter — so the read-only guard would
be silently dropped. This flag disables the statement cache and moves read-only
enforcement into each transaction, where it travels with the transaction rather than the
session.

The resource guards are moved the same way. Even listed in `track_extra_parameters`,
PgBouncer re-applies a parameter on a backend only if PostgreSQL reports it, and
`statement_timeout`, `lock_timeout`, `work_mem` and `idle_in_transaction_session_timeout`
are not reported — so a query behind the pooler used to run with no statement timeout. In
this mode each transaction sets them with `set_config(…, true)`, in the same round trip
as the read-only check. PgBouncer still refuses a startup parameter it does not know, so
list those four in `track_extra_parameters` (or `ignore_startup_parameters`);
[`tests/infra/pgbouncer/pgbouncer.ini`](tests/infra/pgbouncer/pgbouncer.ini) is a working
configuration.

With the cache off, every statement is the *unnamed* prepared statement. asyncpg runs its
own type-introspection query on that same statement the first time a connection meets a
type it has no codec for (an enum, a domain, an extension type). Results are therefore
read through a cursor iterator, which re-sends the statement before binding it; an
`await`ed cursor does not, and that is what produced
`bind message supplies 0 parameters, but prepared statement "" requires 1` on the first
such query per connection (and never on a retry).

In Brandlocus mode this flag is server-wide: it applies to every target connection, not
only to the platform database it is often set for.

The server's startup self-test is what catches this in the first place: without the flag,
`/health/ready` reports `read_only_guard_unverified` rather than serving traffic with the
guard missing.

### Troubleshooting

| Symptom | Cause |
|---|---|
| `HTTP 421 Misdirected Request` | `MCP_ALLOWED_HOSTS` is set but does not include your domain. Leave it empty behind a proxy. |
| `401 unauthorized` | Missing/wrong `Authorization: Bearer`, or wrong scheme |
| `/health/ready` → `read_only_guard_unverified` | A pooler is dropping the read-only setting; see above |
| `/health/ready` → `database_unreachable` | Check `DATABASE_URL`, network reachability, and `pg_hba.conf` |
| `FATAL: ... must be a plain libpq DSN` | Remove `+asyncpg`/`+psycopg2` from `DATABASE_URL` |
| `query_timeout` on a legitimate query | Raise `STATEMENT_TIMEOUT_MS` **and** `QUERY_TIMEOUT_SECONDS`, keeping the former lower |
| Results always truncated | Raise `MAX_RESULT_ROWS`/`MAX_RESULT_BYTES`, or aggregate in SQL |
| `protocol_error`: `bind message supplies 0 parameters, but prepared statement "" requires 1` | Fixed in this version (see [PgBouncer](#pgbouncer-and-connection-poolers)). If it reappears, a pooler between the server and the database is mixing up statements |
| Connecting through PgBouncer fails with `unsupported startup parameter` | Add `statement_timeout, lock_timeout, idle_in_transaction_session_timeout, temp_file_limit, work_mem` to PgBouncer's `track_extra_parameters` |

---

## Development

```bash
uv sync --extra dev

uv run ruff check .          # lint
uv run mypy app              # types
uv run pytest                # unit + security (no database needed)
```

Integration tests need PostgreSQL and are skipped unless `TEST_DATABASE_URL` is set. The
pooler tests also need a PgBouncer in transaction mode, via `TEST_PGBOUNCER_URL`.
[`tests/infra/docker-compose.yml`](tests/infra/docker-compose.yml) starts both:

```bash
docker compose -f tests/infra/docker-compose.yml up -d --wait

TEST_DATABASE_URL=postgresql://postgres:pw@127.0.0.1:15432/postgres \
TEST_PGBOUNCER_URL=postgresql://postgres:pw@127.0.0.1:16432/postgres \
  uv run pytest

docker compose -f tests/infra/docker-compose.yml down -v
```

The host ports are overridable (`PGMCP_TEST_PG_PORT`, `PGMCP_TEST_PGBOUNCER_PORT`); Windows
commonly reserves the 55xxx range. The PgBouncer is deliberately strict: transaction
mode, no prepared-statement tracking, and two server connections shared by every client.

Set `REQUIRE_DB=1` (and `REQUIRE_PGBOUNCER=1`) in CI to turn those skips into failures —
otherwise a broken CI database makes the integration suite silently vanish, which is
worse than failing.

### Test layout

| Directory | Needs a database? | Covers |
|---|---|---|
| `tests/unit` | No | Settings, result serialization, error mapping and `retryable`, tool surface, SDK contract, per-caller instructions and `tools/list_changed` over HTTP, audit outcomes |
| `tests/security` | No | SQL policy corpus (including the DDL allow-list and catalog rule), the migration splitter and floor, identifier quoting, auth, secret redaction, HTTP transport |
| `tests/integration` | Yes | Read-only enforcement, catalog queries, CRUD, DDL, timeouts, full MCP protocol, unnamed-statement regression, guards behind PgBouncer, transactions and dry runs, managed backups and restore, RLS on Supabase-style API schemas (`anon`/`authenticated` with default privileges), reviewed migrations from proposal to apply |

Around 85% of the suite runs with no database, which is deliberate: the SQL policy and
result layers are pure, so the entire security corpus runs in under a second.

Two tests assert *structural* properties over the source: that layers below the MCP
boundary never import the SDK, and that user SQL never reaches `conn.execute()`. Both
would otherwise be conventions that quietly decay.

---

## Architecture

```
app/
  main.py                  process entry point, uvicorn, signal handling
  exceptions.py            domain errors with stable codes (no dependencies)
  version.py               build identity for /health
  config/settings.py       pydantic-settings, fail-fast validation
  config/logging.py        structlog JSON with redaction
  observability/redact.py  secret scrubbing (logs and error messages)
  sql/parse.py             sqlglot -> statement classification    (pure)
  sql/policy.py            allow/deny decision                     (pure)
  sql/identifiers.py       validation and quoting                  (pure)
  db/pool.py               asyncpg pools, read-only guard, self-test
  db/execute.py            cursor-based execution, EXPLAIN
  db/transaction.py        execute_transaction: all-or-nothing, dry runs
  db/backups.py            managed backup schema, copies, cascade graph, restore plans
  db/deletes.py            delete_rows with backup / batches / dry run
  db/effects.py            triggers and FK actions a write sets off
  db/exposure.py           API-exposed schemas, RLS on new tables there
  db/results.py            JSON coercion, row/byte/cell budgets
  catalog/                 pg_catalog queries, as (sql, params)
  context.py               AppContext, ToolDeps, multi-tenancy seam
  lifecycle.py             AppState for health probes and draining
  sql/migration.py         migration splitter, the floor, reviewer warnings  (pure)
  db/migration.py          running a reviewed migration in one transaction
  platform/                the Brandlocus platform DB: migration proposals and approvals
  tools/                   the 35 tools, as thin adapters
  mcpsrv/server.py         composition root
  mcpsrv/auth.py           bearer middleware
  mcpsrv/middleware.py     request logging and audit outcome, per-caller instructions
                           and tools/list_changed, concurrency cap
  mcpsrv/errors.py         the single error boundary
  api/health.py            liveness and readiness
```

Dependencies run one way only. `sql/`, `db/` and `catalog/` never import the MCP SDK, so
they are testable without it and error translation happens in exactly one place. A test
enforces this.

Tools are attached by `register(mcp, deps, translator)` functions rather than import-time
decorators. Import-time registration is cached, which would make it impossible to build
two servers in one process — and that is precisely the test that matters most here
("assert the tool set under `READ_ONLY=true` *and* under `false`"). Each tool is a
two-line adapter over an implementation that takes a `Database` and plain arguments, so
the logic is unit-testable and an SDK change touches only the adapters.

### Multi-tenancy

Left as a seam, not built. `resolve_database(ctx)` in `app/context.py` returns the single
pool today; adding tenancy means changing that one function to select a pool, set a role,
or apply an RLS session variable from the authenticated principal. `SecretVerifier` in
`app/mcpsrv/auth.py` is the matching seam for per-tenant tokens.

A `TenantContext` object with one possible value was deliberately *not* added: it would
thread through all 27 tool signatures and every fixture while carrying no information.

---

## Known limits

Stated plainly, because a security control you misunderstand is worse than one you
don't have.

- **`ALLOWED_SCHEMAS` is best-effort on raw SQL.** It is enforced exactly on qualified
  table references and on `CREATE`/`DROP SCHEMA`, but an unqualified name resolves
  through `search_path` at execution time, and set-returning functions can produce rows
  with no attributable schema. `pg_catalog` and `information_schema` are readable
  regardless (see [System catalogs](#system-catalogs)). Database grants are the
  authoritative control.
- **Server-side cursors bound what we transfer, not what PostgreSQL does.** A query with
  a sort or hash aggregate is fully computed server-side before the first row is
  available. Cursors prevent *our* memory blowing up; they do not make a big query cheap.
- **`EXPLAIN ANALYZE` ignores output limits** because the rows are consumed inside
  PostgreSQL and never sent to us. It costs exactly as much as running the query, bounded
  only by `statement_timeout`. That is why it is gated.
- **Read-only mode does not prevent resource exhaustion.** See
  [Resource limits](#resource-limits).
- **`jsonb` is decoded to objects; `numeric` is returned as a string.** The latter is
  deliberate — `numeric(38,10)` does not survive float64, and silently losing precision
  on monetary data is the worst available failure. `NaN`/`Infinity` become `null`, since
  they are not valid JSON.
- **A shared bearer secret is a single principal.** There is no per-user attribution, and
  every client with the token has identical access.
- **A connection's own row and byte caps are not enforced yet.** The dashboard stores
  `max_result_rows` / `max_result_bytes` per connection, but results are capped by this
  server's `MAX_RESULT_ROWS` / `MAX_RESULT_BYTES`. `database_info` and the instructions
  report the cap that is actually applied.
- **A non-superuser role must be allowed to set `temp_file_limit`.** The server sends it
  at connect time and only superusers may set it, so a least-privilege role (as in the
  deploy guide) is refused at connect. On PostgreSQL 15+:
  `GRANT SET ON PARAMETER temp_file_limit TO mcp_readonly;`
- **The `initialize` instructions are per session.** They are written for the caller's
  connection when the session starts and cannot be re-sent; a later permission change
  arrives as `notifications/tools/list_changed`, and `database_info` is always current.
- **A dry run executes.** Its database effects are rolled back, but it costs what the
  real run costs, holds the same locks while it runs, and anything a trigger does outside
  the database is not undone.
- **Batched deletes are not one transaction.** Each batch commits on its own; a call that
  stops early says so. Use `execute_transaction` when the whole delete must be atomic.
- **Cascade backups have limits.** `delete_rows(backup=true)` copies `ON DELETE CASCADE`
  dependants up to three levels, along a tree of distinct tables; anything else is
  refused with a pointer to `backup_query`. Rows whose reference is set to NULL are
  reported, not copied.
- **A reviewed migration's bodies are checked by a person, not the server.** The floor
  holds for every top-level statement, but code inside functions and `DO` blocks is
  flagged, not refused. With **Skip admin approval** on, no one reads it before it runs.
  A migration interrupted after its database commit but before the
  platform records it shows as `applying`; check the database before re-proposing.
- **Row level security on new tables covers tables only.** A view or materialized view in
  an API-exposed schema gets a warning, not a fix. Policies are not created: with RLS on
  and no policy, the API roles see nothing until someone writes one.

---

## License

MIT — see [LICENSE](LICENSE).
