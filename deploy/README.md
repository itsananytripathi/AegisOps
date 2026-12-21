# AegisOps Deployment Guide

AegisOps separates public application traffic from the private Google Workspace MCP sidecar and PostgreSQL database.

## Services

| Service | Network Exposure | Port | Role |
|---|---|---|---|
| `aegisops-ui` | Public (behind HTTPS proxy) | `8501` | Streamlit interface calling the authenticated API |
| `aegisops-api` | Public (behind HTTPS proxy) | `8000` | Authenticated FastAPI backend, approval gate, LangGraph orchestrator |
| `workspace-mcp` | **Private internal network only** | `8001` | Pinned `google_workspace_mcp` v2.10.2 sidecar |
| `postgres` | **Private internal network only** | `5432` | Durable state, proposals, idempotency, audit, LangGraph checkpoints |

## Security configuration for `workspace-mcp`

Never use a broad default tool tier (`core` is NOT read-only). Always set:

```text
MCP_ENABLE_OAUTH21=true
EXTERNAL_OAUTH21_PROVIDER=true
WORKSPACE_MCP_STATELESS_MODE=true
WORKSPACE_MCP_PERMISSIONS=gmail:readonly+drafts sheets:readonly calendar:full
WORKSPACE_MCP_DISABLED_TOOLS=list_spreadsheets,send_gmail_message,modify_gmail_message_labels,batch_modify_gmail_message_labels,manage_gmail_label,manage_gmail_filter,create_spreadsheet,modify_sheet_values,manage_calendar,manage_out_of_office,manage_focus_time
```

- The `+` union syntax (`gmail:readonly+drafts`) is mandatory because cumulative `gmail:drafts` would otherwise include `gmail.modify` (which implies `gmail.send`).
- Disabling `list_spreadsheets` eliminates the need for `drive.readonly` (spreadsheets are read by ID/URL using `spreadsheets.readonly` only).
- Stateless Resource-Server mode eliminates the second refresh-token store inside `workspace-mcp`.
- See [LIVE_GOOGLE_TEST_SETUP.md](LIVE_GOOGLE_TEST_SETUP.md) for dedicated test account setup.

## Required environment variables

Generate strong random secrets (`openssl rand -hex 32`) for:
- `APP_SECRET_KEY` (minimum 32 chars; startup fails fast in production if missing)
- `TOKEN_ENCRYPTION_KEY` (minimum 32 chars; used via HKDF-SHA256 for Fernet token encryption)
- `POSTGRES_PASSWORD`
- `WORKSPACE_MCP_AUTH_TOKEN` (when using bearer auth/gateway verification)

Google OAuth 2.0:
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET`
- `GOOGLE_OAUTH_REDIRECT_URI` (register exact URL in Google Cloud Console, e.g. `https://<api-domain>/workspace/oauth/callback`)

Optional LLM:
- `OPENAI_API_KEY` (if unset in dev/test, deterministic offline planner is used)
- `OPENAI_MODEL` (default `gpt-4o-mini`)

## Local Docker Compose

```bash
cp .env.example .env
# Populate POSTGRES_PASSWORD, APP_SECRET_KEY, TOKEN_ENCRYPTION_KEY, Google OAuth credentials
docker compose up --build -d
docker compose exec aegisops-api alembic upgrade head
curl -f http://127.0.0.1:8000/health
curl -f http://127.0.0.1:8000/ready
```

## Render deployment (`render.yaml`)

1. Connect the repository as a Render Blueprint pointing to `render.yaml`.
2. Supply the `sync: false` secrets in the Render dashboard (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_OAUTH_REDIRECT_URI`, `OPENAI_API_KEY`, `ALLOWED_CORS_ORIGINS`, `AEGISOPS_API_BASE_URL`).
3. Confirm `aegisops-workspace-mcp` is deployed as a **Private Service** (`pserv`).
4. Note: Render PostgreSQL URLs may start with `postgres://` or `postgresql://`; set `DATABASE_URL` to use `postgresql+psycopg://...` if required by SQLAlchemy psycopg3 driver.
5. `preDeployCommand: alembic upgrade head` runs schema migrations automatically before traffic shifts.
6. Verify remote health checks: `GET https://<api-domain>/health` and `GET https://<api-domain>/ready`.

## Rollback

1. Roll back the Render service deploy (or `docker compose up -d` using the previous image tag).
2. If a schema migration must be reverted: `alembic downgrade -1`.
3. Never commit `.env`, OAuth secrets, or database dumps.
