# Deploying Postgre MCP on Vercel

This project can run as a Vercel Python ASGI Function. The Vercel entrypoint is
`app/vercel.py`; the public MCP endpoint remains `/mcp`.

## 1. Push this directory to Git

Commit the Vercel files, but never commit `.env` or any connection string.

```bash
cd postgre_mcp
git add app/vercel.py vercel.json .vercelignore VERCEL_DEPLOYMENT.md
git commit -m "Add Vercel deployment entrypoint"
git push
```

## 2. Create the Vercel project

1. In the Vercel dashboard, choose **Add New → Project** and import the repository.
2. Set **Root Directory** to `postgre_mcp`.
3. Vercel detects the Python ASGI application through `[tool.vercel]` in
   `pyproject.toml`.
4. Do not set a custom build command or output directory.

## 3. Add Production environment variables

In **Settings → Environment Variables**, add these values for **Production** only:

```dotenv
PLATFORM_DATABASE_URL=<Neon pooled connection string>
ENCRYPTION_MASTER_KEY=<same value used by brandlocus-web>
MCP_AUTH_ENABLED=true
MCP_STATELESS_HTTP=true
MCP_JSON_RESPONSE=true
DATABASE_POOL_MIN_SIZE=0
DATABASE_POOL_MAX_SIZE=2
MAX_CONCURRENT_REQUESTS=2
DATABASE_SSL_MODE=require
LOG_FORMAT=json
LOG_LEVEL=INFO
```

Use the original pooled Neon URL with `sslmode=require` (and
`channel_binding=require` if Neon supplied it). Do **not** set `MCP_SECRET` in
Brandlocus multi-tenant mode; developer tokens are verified against
`developer_tokens` in the platform database.

Do not add production credentials to Preview deployments. Use a separate Neon branch
and credentials if preview deployments need database access.

## 4. Deploy and verify

Click **Deploy**. Once deployment is ready, verify these public endpoints:

```text
https://<your-project>.vercel.app/health
https://<your-project>.vercel.app/health/ready
```

`/health/ready` must return HTTP 200 before configuring an MCP client.

Then configure Cursor or another client:

```json
{
  "mcpServers": {
    "neon-dev": {
      "type": "http",
      "url": "https://<your-project>.vercel.app/mcp",
      "headers": {
        "Authorization": "Bearer bl_live_dev_<new-token>"
      }
    }
  }
}
```

## 5. Move the custom domain (optional)

In Vercel, open **Settings → Domains**, add `postgrey-mcp.brandlocus.xyz`, then
apply the DNS record Vercel displays. Wait until Vercel marks the domain as valid, and
only then remove the old Dockploy DNS record. The MCP URL becomes:

```text
https://postgrey-mcp.brandlocus.xyz/mcp
```

## Vercel-specific operating notes

Vercel Functions can be created and stopped between requests, so this deployment uses
stateless HTTP and JSON responses. Do not rely on in-memory MCP sessions, caches, or
connection pools surviving between invocations. The function duration is set to 60
seconds; keep the server query timeout below that value.
