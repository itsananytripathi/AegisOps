# Live Google Workspace Sandbox Integration Setup (Opt-In)

Never run live integration tests against a personal or production inbox. Use a dedicated, isolated Google test account. **Never paste real OAuth secrets, client secrets, or tokens into chat or commit them to Git.**

## 1. Google Cloud Console setup

1. Create a dedicated Google Cloud project (e.g. `aegisops-sandbox`).
2. Enable **only** these 3 APIs:
   - **Gmail API**
   - **Google Sheets API**
   - **Google Calendar API**
   *(Google Drive API is NOT required because `list_spreadsheets` is blocked and Sheets are read strictly by spreadsheet ID/URL.)*
3. Configure **OAuth consent screen** → External → **Testing** mode → add **only your dedicated test Gmail address** under Test Users.
4. Add these exact **minimum** scopes:
   - `openid`, `email`, `profile`
   - `https://www.googleapis.com/auth/spreadsheets.readonly`
   - `https://www.googleapis.com/auth/gmail.readonly`
   - `https://www.googleapis.com/auth/gmail.compose` *(Honest limitation: Google has no draft-only scope; `gmail.compose` includes send at Google's API layer, blocked inside AegisOps/MCP.)*
   - `https://www.googleapis.com/auth/calendar.readonly`
   - `https://www.googleapis.com/auth/calendar.events` *(Honest limitation: permits create/update/delete at Google's API layer; update/delete/move/RSVP are blocked inside AegisOps.)*
5. Create an **OAuth 2.0 Client ID** → Application type: **Web application**.
6. Register exact **Authorized redirect URIs**:
   - Local: `http://127.0.0.1:8000/workspace/oauth/callback`
   - Cloud: `https://<your-api-domain>/workspace/oauth/callback`

## 2. Single authoritative token ownership chain

```text
Google OAuth 2.0 (PKCE S256 + single-use CSRF state)
  → AegisOps PostgreSQL `workspace_tokens` (Fernet-encrypted via HKDF-SHA256)
  → AegisOps `access_token_provider` refreshes internally when within 60s of expiry
  → Sends ONLY short-lived `Authorization: Bearer ya29...` per MCP request
  → Private stateless `workspace-mcp` (`EXTERNAL_OAUTH21_PROVIDER=true`, zero refresh tokens stored)
  → Upstream `ExternalOAuthProvider.verify_token()` validates via Google `userinfo` API
  → Google Workspace APIs (Sheets / Gmail / Calendar)
```

- **Disconnection & revocation:** `DELETE /workspace/disconnect` revokes at Google's `/revoke` endpoint and deletes the single encrypted row in AegisOps PostgreSQL.
- **Note:** `TRUST_GATEWAY_IDENTITY=true` (ES256 proxy mode) and `MCP_ENABLE_OAUTH21=true` (delegated bearer mode) are mutually exclusive upstream. Use delegated bearer mode for the single-store MVP.

## 3. Prepare isolated test fixtures in the test account

1. Create a Google Sheet titled `AegisOps Test Meetings` with header:
   `Name | Email | Topic | Preferred_Time | Status`
   and 1 row (`Status = Pending`) pointing to your test email address.
2. Send 1 benign test email to the test inbox containing the word `meeting`.
3. Add 1 dummy busy event on the test primary calendar to observe free/busy conflict shifting.

## 4. Local startup & opt-in live tests

### A. Local development startup (allows HTTP loopback OAuth callback)

Ensure your local `.env` (never committed) includes:

```text
APP_ENV=development
COOKIE_SECURE=false
GOOGLE_OAUTH_REDIRECT_URI=http://127.0.0.1:8000/workspace/oauth/callback
POSTGRES_PASSWORD=<local-dev-password>
APP_SECRET_KEY=<32+-char-random-secret>
TOKEN_ENCRYPTION_KEY=<32+-char-random-secret>
GOOGLE_CLIENT_ID=<your-web-client-id>
GOOGLE_CLIENT_SECRET=<your-web-client-secret>
```

Then start the local stack (note `docker-compose.yml` defaults `APP_ENV` to `production` unless set to `development` in `.env`):

```bash
docker compose up -d
```

For **staging/production**, `APP_ENV=production`, `COOKIE_SECURE=true`, PostgreSQL, and a non-loopback `https://` `GOOGLE_OAUTH_REDIRECT_URI` are strictly enforced at startup.

### B. Read-only + blocked-tool live verification (default safe run)

```bash
export AEGISOPS_LIVE_TESTS=1
export WORKSPACE_MCP_URL=http://127.0.0.1:8001/mcp
export AEGISOPS_LIVE_GOOGLE_EMAIL="your-test-account@gmail.com"
export AEGISOPS_LIVE_SPREADSHEET_ID="<spreadsheet-id-from-url>"
export AEGISOPS_LIVE_SHEET_RANGE="Sheet1!A1:F10"
export AEGISOPS_LIVE_GMAIL_QUERY="meeting"
# Obtain a short-lived ya29.* access token via AegisOps OAuth flow (never commit/log it!)
export AEGISOPS_LIVE_ACCESS_TOKEN="<short-lived-access-token>"
.venv/bin/pytest -m live -v
```

### C. Include approved Gmail draft & Calendar event creation (double opt-in)

```bash
export AEGISOPS_LIVE_ENABLE_WRITES=1
.venv/bin/pytest -m live -v
```

*(Creates 1 Gmail draft — NEVER sent — and 1 synthetic Calendar event marked `[AegisOps Sandbox]`.)*

## 5. Pre-push Git checklist

Note: this directory is not yet initialized as a Git repository (`git status` reported `not a git repository`). Before pushing to GitHub Actions CI:

1. `git init` and verify `.gitignore` excludes `.env`, `*.db`, `*client_secret*.json`, `token.json`, `credentials.json`, and `.venv/`.
2. Decide whether to exclude temporary reference directories (`google_workspace_mcp-main/`, `Google-Workspace-Agent-main/`) from the Git commit so only AegisOps is pushed.
3. Verify CI runs `lint-and-test`, `postgres-verification`, and `docker-build` with **zero** real Google credentials required.
