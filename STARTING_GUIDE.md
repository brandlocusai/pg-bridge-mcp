# Brandlocus Postgre MCP — Complete Getting Started Guide

Welcome to **Brandlocus Postgre MCP**! This guide walks you through setting up the platform from scratch, configuring administrators and developers, and connecting your AI assistant (Claude Desktop, Cursor, Windsurf, or VS Code / Cline) to your databases.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Step 1: Environment Variables & Encryption Keys](#step-1-environment-variables--encryption-keys)
3. [Step 2: Database Schema Initialization](#step-2-database-schema-initialization)
4. [Step 3: Bootstrapping the Super Admin](#step-3-bootstrapping-the-super-admin)
5. [Step 4: Launching the Services](#step-4-launching-the-services)
6. [Step 5: Administrator Flow (Adding Databases & Provisioning Developers)](#step-5-administrator-flow)
7. [Step 6: Developer Flow (Signing In & Generating Tokens)](#step-6-developer-flow)
8. [Step 7: Connecting AI Clients](#step-7-connecting-ai-clients)
9. [Step 8: Monitoring Query Audit Logs](#step-8-monitoring-query-audit-logs)
10. [Troubleshooting & FAQ](#troubleshooting--faq)

---

## 1. Prerequisites

Before beginning, ensure you have the following installed on your machine:

- **Node.js**: v18.18+ or v20+ (`node -v`)
- **npm**: v9+ (`npm -v`)
- **Python**: v3.12+ or v3.13+ (`python --version`)
- **uv** (Recommended Python package manager):
  - Install on Windows PowerShell: `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`
  - Install on Linux/macOS: `curl -LsSf https://astral.sh/uv/install.sh | sh`
- **Neon PostgreSQL Project**:
  - A free or paid [Neon Database](https://neon.tech) account.
  - Enable **Neon Auth** in your Neon Console.

---

## Step 1: Environment Variables & Encryption Keys

### 1. Generate the Master Encryption Key

Connection strings to your target databases are encrypted with **AES-256-GCM** before being stored. Both the Next.js control plane and Python data plane must share this key.

Generate a 32-byte hex key using one of these commands:

```bash
# Using OpenSSL:
openssl rand -hex 32

# Or using Python:
python -c "import secrets; print(secrets.token_hex(32))"
```

Save this 64-character hex string (e.g. `4f8c9b2e...`).

---

### 2. Configure `brandlocus-web/.env.local`

Create a file named `.env.local` inside `brandlocus-web/`:

```env
# 1. Neon Platform Database Connection String
PLATFORM_DATABASE_URL=postgresql://user:password@ep-your-project.us-east-1.aws.neon.tech/brandlocus_mcp?sslmode=require

# 2. Neon Auth (Managed Better Auth configuration from Neon Console)
NEON_AUTH_BASE_URL=https://ep-your-project.neonauth.us-east-1.aws.neon.tech/neondb/auth
NEON_AUTH_COOKIE_SECRET=generate_a_random_32_char_cookie_secret_string_here

# 3. Shared AES-256 Master Encryption Key (from above)
ENCRYPTION_MASTER_KEY=your_64_character_hex_key_here

# 4. MCP Server Public URL
NEXT_PUBLIC_MCP_SERVER_URL=http://localhost:8000/mcp
```

---

### 3. Configure `postgre_mcp/.env`

Create a file named `.env` inside `postgre_mcp/`:

```env
# 1. Point to the SAME Neon platform database and encryption key
PLATFORM_DATABASE_URL=postgresql://user:password@ep-your-project.us-east-1.aws.neon.tech/brandlocus_mcp?sslmode=require
ENCRYPTION_MASTER_KEY=your_64_character_hex_key_here

# 2. Server Transport & Security
MCP_HOST=0.0.0.0
MCP_PORT=8000
MCP_PATH=/mcp
MCP_AUTH_ENABLED=true
READ_ONLY=true
```

---

## Step 2: Database Schema Initialization

Run the automated migration runner to create the necessary tables in your Neon database (`neon_auth.*`, `platform_profiles`, `database_connections`, `developer_connections`, `developer_tokens`, and `mcp_audit_logs`):

```bash
cd brandlocus-web
npm install
npm run db:init
```

You should see:
```
[Database Init] Connecting to Neon Database...
[Database Init] Running init-db.sql migration...
[Database Init] Schema migration completed successfully!
```

---

## Step 3: Bootstrapping the Super Admin

Public registration is completely disabled for security. The initial Super Admin account is created via the CLI:

```bash
npm run admin:create
```

You will be prompted interactively for:
1. **Admin Email** (e.g. `admin@yourcompany.com`)
2. **Admin Password** (min 8 characters)
3. **Full Name** (e.g. `Super Admin`)

*(Optional) Non-interactive creation:*
```bash
npm run admin:create -- --email admin@yourcompany.com --password "StrongPassword123!" --name "Super Admin"
```

---

## Step 4: Launching the Services

Open two terminal windows:

### Terminal 1: Next.js Control Plane
```bash
cd brandlocus-web
npm run dev
```
> Control plane runs at: **`http://localhost:3000`**

### Terminal 2: Python MCP Data Plane
```bash
cd postgre_mcp
uv sync --extra dev
uv run python -m app.main
```
> Data plane runs at: **`http://localhost:8000/mcp`**

Verify the server is healthy:
```bash
curl http://localhost:8000/health
# Response: {"status":"healthy","name":"postgres-mcp","version":"1.0.0"}
```

---

## Step 5: Administrator Flow

### 1. Log into the Admin Console
Navigate directly to: **[http://localhost:3000/admin](http://localhost:3000/admin)**

Enter your Super Admin email and password.

---

### 2. Register Target PostgreSQL Databases
1. Go to **Connections** in the sidebar (`http://localhost:3000/connections`).
2. Click **Add Connection**.
3. Fill in the connection details:
   - **Connection Name** and **Slug Identifier**: e.g. `Production Analytics`, `prod-analytics`
   - **PostgreSQL Connection URL (DSN)**: `postgresql://user:pass@db.example.com:5432/analytics?sslmode=require`
   - **Read-Only Guard**: on by default (strongly recommended for AI safety). Turning it off
     allows `INSERT`/`UPDATE`/`DELETE`, transactions and managed backups.
   - **Allow schema changes (DDL)** and **Dangerous tools**: off by default.
   - **Allow reviewed migrations**: off by default. Lets agents propose migration files for
     you to approve on the **Migrations** page (see below). Needs Read & Write.
   - **Skip admin approval**: off by default. With reviewed migrations on, agents apply
     their migrations without waiting for you; they still appear on the **Migrations** page.
   - **Statement Timeout (ms)** and **Max Result Rows**: per-query limits.
   - **Max per-call timeout (ms)**: how long a single write may ask to run. Leave blank to
     allow no more than the statement timeout.
   - **API-exposed schemas**: the schemas Supabase/PostgREST serves. Leave blank to let the
     MCP server detect them; tables an agent creates there get row level security.
   - **Allowed Schemas**: e.g. `public, analytics`. Test Connection fills this in.
4. Click **Test Connection** — Brandlocus will verify ping latency, PostgreSQL version, and schema accessibility.
5. Click **Save Connection** — the DSN is encrypted via AES-256-GCM before saving.

---

### 3. Provision Developer Accounts
1. Go to **Developers** in the sidebar (`http://localhost:3000/developers`).
2. Click **Provision Developer**.
3. Enter the developer's details:
   - **Full Name**: e.g. `Alice Developer`
   - **Email**: e.g. `alice@yourcompany.com`
   - **Password**: Set an initial password for the developer
   - **Permitted Databases**: Select which registered databases Alice can access
4. Click **Create Developer Account**.
5. Provide the email and password to Alice.

---

## Step 6: Developer Flow

### 1. Developer Login
Developers visit the default application entry point:
**[http://localhost:3000](http://localhost:3000)** (or [http://localhost:3000/sign-in](http://localhost:3000/sign-in))

Any unauthenticated attempt to visit the platform automatically redirects to the Developer Portal.

---

### 2. View Permitted Databases
On the **Overview** dashboard, the developer will see only the databases assigned to them by the Admin.

---

### 3. Generate an MCP Token
1. Go to **Tokens** (`http://localhost:3000/tokens`).
2. Click **Generate New Token**.
3. Choose a descriptive name (e.g. `Alice MacBook Pro Claude`) and an expiration (e.g. 30 days).
4. Click **Generate**.
5. Copy the minted bearer token (it starts with `bl_live_dev_...`).

> **Note**: Tokens are hashed with SHA-256 before storage in Neon. The plaintext token is shown only once upon creation.

---

## Step 7: Connecting AI Clients

On the **Tokens** page, Brandlocus provides ready-to-use configuration snippets. Select your client below:

### Option A: Claude Desktop

Open your configuration file:
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

Add the server entry:

```json
{
  "mcpServers": {
    "brandlocus-postgres": {
      "url": "http://localhost:8000/mcp",
      "headers": {
        "Authorization": "Bearer bl_live_dev_YOUR_COPIED_TOKEN"
      }
    }
  }
}
```

Restart Claude Desktop. Look for the hammer/tools icon to verify 27 PostgreSQL tools are active!

---

### Option B: Cursor

1. Open Cursor Settings -> **Features** -> **MCP**.
2. Click **+ Add New MCP Server**.
3. Fill in:
   - **Name**: `brandlocus-postgres`
   - **Type**: `SSE` or `HTTP`
   - **Server URL**: `http://localhost:8000/mcp`
   - **Headers**:
     - Key: `Authorization`
     - Value: `Bearer bl_live_dev_YOUR_COPIED_TOKEN`

Or add directly to `.cursor/mcp.json` in your workspace:

```json
{
  "mcpServers": {
    "brandlocus-postgres": {
      "url": "http://localhost:8000/mcp",
      "headers": {
        "Authorization": "Bearer bl_live_dev_YOUR_COPIED_TOKEN"
      }
    }
  }
}
```

---

### Option C: Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "brandlocus-postgres": {
      "url": "http://localhost:8000/mcp",
      "headers": {
        "Authorization": "Bearer bl_live_dev_YOUR_COPIED_TOKEN"
      }
    }
  }
}
```

---

### Option D: VS Code / Cline

Add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "brandlocus-postgres": {
      "type": "http",
      "url": "http://localhost:8000/mcp",
      "headers": {
        "Authorization": "Bearer bl_live_dev_YOUR_COPIED_TOKEN"
      }
    }
  }
}
```

---

## Step 8: Monitoring Query Audit Logs

Administrators can monitor AI agent interactions in real time:

1. Log into **[http://localhost:3000/admin](http://localhost:3000/admin)**.
2. Navigate to **Audit Logs** (`/audit`).
3. Inspect:
   - Developer email and token ID.
   - Target database accessed.
   - MCP tool called (e.g. `list_tables`, `execute_sql`, `describe_table`) and the SQL it ran.
   - Execution duration, rows returned or affected, and status: `success`, `policy_violation`
     (refused by the SQL guard before reaching the database), `timeout`, or `error`, with the
     error code (for example `schema_not_allowed` or `undefined_table`).

### Reviewing agent migrations

On a connection with **Allow reviewed migrations** on, an agent can call
`propose_migration` with a migration file. The MCP server checks it, runs it against the
database and rolls it back, and stores it for review. Nothing changes until you approve:

1. Open **Migrations** (`/migrations`). Pending migrations are listed first.
2. Expand one to read the SQL, the server's warnings (code inside functions and DO blocks
   is not analysed by the server, so read it) and the dry-run report.
3. **Approve this text** or **Reject**, with an optional note. Approval covers exactly the
   text shown; if it changes, it needs a new review.
4. The agent then calls `apply_migration`, which runs it once, in one transaction, and the
   page shows it as `applied` or `failed`.

GRANT/REVOKE, role, system, default-privilege and ownership changes are refused even in an
approved migration.

To let agents apply migrations without your approval on a connection, turn on **Skip admin
approval** as well. `propose_migration` still checks and dry-runs each file, then stores it
already approved, and the agent applies it straight away. It shows on the Migrations page
as approved with the note *Auto-approved*; you can still reject it there until it is
applied. Leave it off on databases where you want to read every migration first.

---

## Troubleshooting & FAQ

### 1. `401 Unauthorized` when client connects to MCP server
- Verify the header format is `Authorization: Bearer bl_live_dev_...`.
- Ensure the token was not revoked in the Developer Portal.
- Confirm `PLATFORM_DATABASE_URL` in `postgre_mcp/.env` points to the same Neon database where the token was minted.

### 2. Decryption Error / `Ciphertext corrupted`
- Verify that `ENCRYPTION_MASTER_KEY` in `postgre_mcp/.env` is **identical** to `ENCRYPTION_MASTER_KEY` in `brandlocus-web/.env.local`.

### 3. Developer can't see databases
- As Admin, go to **Developers**, edit the developer, and ensure at least one database checkbox is checked under **Assigned Databases**.

### 4. Admin cannot log in at `/admin`
- Ensure you used the email from `npm run admin:create`.
- If needed, run `npm run admin:create` again with another email or update your existing password.

### 5. Client receives "Write queries are forbidden in read-only mode"
- This is normal safety enforcement. Target databases are set to `read_only = true` by default to prevent LLMs from executing `DROP`, `DELETE`, or `UPDATE`. If writes are truly required, disable `Read Only` on that specific connection in the Admin Console.
