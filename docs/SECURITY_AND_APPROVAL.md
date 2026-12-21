# Security and approval design

## Enforced trust boundaries

1. **Identity:** Derived exclusively from pinned `HS256` JWT + active non-revoked server-side `user_sessions` row (`src/aegisops/auth/security.py`). Client-supplied `user_id`/`username` fields are ignored/rejected.
2. **Untrusted Workspace content:** All Sheets, Gmail, and Calendar text is sanitized, checked for injection signatures, and wrapped in `<untrusted_workspace_data source="...">` tags (`src/aegisops/quality/policies.py`). Delimiter-closing input from users fails closed (`422`).
3. **Planner write isolation:** `WorkflowOrchestrator` wraps the MCP client in `ReadOnlyToolGuard` before constructing the LangGraph graph. Even if prompted to write, the planner structurally raises `ToolNotAllowedError`.
4. **Private MCP sidecar:** `google_workspace_mcp` runs on an internal-only Docker/Render network with zero public port mapping, restricted via `WORKSPACE_MCP_PERMISSIONS="gmail:readonly+drafts sheets:readonly calendar:full"` and explicit `WORKSPACE_MCP_DISABLED_TOOLS`.
5. **Single execution path:** Only `src/aegisops/act/dispatcher.py` invokes `call_tool(..., allow_writes=True)`, immediately after `ApprovalService.claim_for_execution()`. `validate_tool_call()` pins `action="create"` and rejects mutation-only args (`event_id`, `response`, `rsvp_comment` on `manage_event`; `draft_id`, `clear_fields` on `draft_gmail_message`). `manage_calendar` (ACL/settings) and `list_spreadsheets` (`drive.readonly`) are explicitly blocked.

## Approval lifecycle & guarantees

Every `ActionProposal` binds:
- `action_id`, `workflow_id`, `correlation_id`
- `user_id` and `google_account_email`
- `action_type` (`save_gmail_draft` or `create_calendar_event`)
- Canonicalized `parameters` validated by strict Pydantic schema (`extra="forbid"`)
- `parameters_sha256` (SHA-256 hex digest of canonical JSON)
- `version` and `parent_action_id`
- `created_at` and `expires_at`
- `approval_status` (`pending | approved | superseded | rejected | expired`)
- `idempotency_key` (unique DB constraint + `idempotency_records` table)
- `execution_status` (`not_started | executing | succeeded | failed | ambiguous_timeout`)

Protections:
- **No approval, no execution:** Executing a `pending` proposal returns `409 Conflict`.
- **Action isolation:** Approving a Gmail draft never authorizes a Calendar event (and vice versa).
- **Tamper detection:** Hash mismatch on client request or direct DB parameter tampering returns `422`.
- **Edit invalidates previous approval:** `decision="edit"` marks the old version `superseded` and creates `version + 1` in `pending` state requiring fresh approval.
- **Reject is permanent:** Executing a rejected proposal returns `409 Conflict`.
- **Replay & duplicate protection:** Atomic SQL `UPDATE ... WHERE execution_status = 'not_started'` + unique `idempotency_records` row blocks concurrent and repeated executions.
- **Ambiguous write timeouts:** Network timeouts during writes transition to `ambiguous_timeout` and never blind-retry.
- **Cross-user isolation:** Accessing or acting on another user's proposal returns `403` and logs `approval.cross_user_blocked`; workflows return `404`.

## OAuth & secrets at rest

- Least-privilege Google OAuth scopes (`GOOGLE_MVP_SCOPES`): `openid`, `email`, `profile`, `spreadsheets.readonly`, `gmail.readonly`, `gmail.compose`, `calendar.readonly`, `calendar.events`. Excludes `https://mail.google.com/`, `gmail.modify`, `gmail.send`, and Sheets writes.
- **Important Google API limitation (honest disclosure):** Google Gmail API does **not** offer a draft-only OAuth scope. `https://www.googleapis.com/auth/gmail.compose` authorizes both managing drafts **and** sending emails at the Google API layer. Disabling `send_gmail_message` blocks sending at the AegisOps / MCP application boundary — it does **not** strip send capability from the raw OAuth token if the token itself were compromised.
- **Upstream MCP permission nuance (verified by executing `auth/permissions.py` and checking decorators):**
  - `gmail:readonly+drafts` → `gmail.readonly`, `gmail.compose` (omits `gmail.modify` and `gmail.send`).
  - `sheets:readonly` → upstream bundles `drive.readonly` + `spreadsheets.readonly`, **but** `read_sheet_values` and `get_spreadsheet_info` only require `spreadsheets.readonly`; disabling `list_spreadsheets` eliminates the need for `drive.readonly` (ID/URL access only).
  - `calendar:full` → `calendar`, `calendar.events`, `calendar.readonly` (even though `manage_event` only checks `calendar_events` in its decorator). AegisOps' own OAuth scope list requests only `calendar.readonly` + `calendar.events`, avoiding the broader `calendar` ACL/settings scope.
- **Single-store token ownership (recommended production architecture):**
  - AegisOps PostgreSQL (`workspace_tokens`, Fernet-encrypted via HKDF-SHA256) is the **sole authoritative refresh-token store**.
  - `workspace-mcp` runs as a **stateless Resource Server** (`MCP_ENABLE_OAUTH21=true`, `EXTERNAL_OAUTH21_PROVIDER=true`, `WORKSPACE_MCP_STATELESS_MODE=true`), holding **zero** refresh tokens and requiring **no** persistent credential volume.
  - Per tool call, AegisOps injects the user's freshly refreshed short-lived Google access token (`Authorization: Bearer ya29...`). Refresh tokens never leave AegisOps and are never exposed to the LLM, frontend, audit logs, or MCP sidecar.
  - `validate_granted_scopes()` fails closed if Google ever returns forbidden overbroad scopes (`mail.google.com`, `gmail.modify`, `gmail.send`, `spreadsheets`, `calendar`, `drive`).
- **Signed ES256 MCP gateway identity + distributed replay store (`src/aegisops/auth/gateway.py`):**
  - Available for proxy deployments using upstream `TRUST_GATEWAY_IDENTITY=true` (mutually exclusive with `MCP_ENABLE_OAUTH21=true`).
  - Mints short-lived (60s TTL) P-256 `ES256` JWT assertions binding `sub`, `email`, `iss`, `aud`, `iat`, `exp`, and unique `jti`, with `DatabaseJtiReplayStore` backed by `gateway_jti_replays` (Alembic `0002_gateway_jti`) and 30s clock-skew leeway. Legitimate retries mint a fresh `jti`.
- **Account-change binding:** `ApprovalService.claim_for_execution()` rejects execution with `409 Conflict` if the user's connected `google_account_email` changed between proposal creation and execution.
- **Deterministic post-plan policy enforcement (`validate_planned_action_policy`):** Strips invisible/bidi control chars, blocks leaked tokens/secrets in proposed email bodies, rejects unrequested `bcc` recipients, caps proposals per workflow (`MAX_PROPOSALS_PER_WORKFLOW`), and flags recipients matching injection-flagged senders (regex email extraction).
- PKCE (`S256`) + single-use expiring CSRF `state` bound to `user_id`.
- Access tokens, refresh tokens, and PKCE verifiers encrypted at rest with Fernet (HKDF-SHA256 key derived from `TOKEN_ENCRYPTION_KEY`).
- Production startup fails fast if `APP_SECRET_KEY` / `TOKEN_ENCRYPTION_KEY` are <32 chars, if `DATABASE_URL` uses SQLite, if `WORKSPACE_MCP_MODE=mock`, if `COOKIE_SECURE=false`, if `GATEWAY_IDENTITY_ENABLED=true` without a private key, or if CORS allows `*`.
- `RedactingJsonFormatter` and `AuditLogger` recursively scrub tokens, secrets, API keys, JWTs, cookies, `Authorization:` headers, OAuth callback query parameters (`?code=`, `&state=`, `&id_token=`), and email body content.
- `RedactAccessLogQueryFilter` (`src/aegisops/quality/policies.py`, adapted from `google_workspace_mcp` v2.10.2 `core/log_formatter.py`) is installed idempotently on `uvicorn.access` during both `configure_logging()` and FastAPI `lifespan()` so OAuth callback query strings are logged as `<path>?<query-redacted>`.
- **Server-side per-request MCP tool narrowing (`X-MCP-Tools`):** `StreamableHTTPWorkspaceMCPClient` sends `X-MCP-Tools` to `workspace-mcp`'s `ToolsetHeaderMiddleware` (`core/server.py:608`) on every request:
  - Read-only `See`/`Think` calls (`ReadOnlyToolGuard` / `allow_writes=False`) send strictly the 8 `READ_ONLY_TOOLS` — `draft_gmail_message` and `manage_event` are hidden and refused server-side (`Unknown tool`).
  - Approved `Act` write calls (`allow_writes=True`) pin `X-MCP-Tools` strictly to the single approved tool (`draft_gmail_message` or `manage_event`).
  - Non-empty unknown/malformed tool names return `[]`, and operator-disabled tools (`WORKSPACE_MCP_DISABLED_TOOLS`, including `send_gmail_message`, `manage_calendar`, `modify_sheet_values`, `list_spreadsheets`) cannot be re-enabled.
  - **Client-side fail-closed guard:** `_normalize_tools_header()` rejects missing, blank, comma-only, or non-ASCII/malformed `X-MCP-Tools` values locally before sending any MCP request; `list_tools()` requires actor context in delegated/gateway mode, and `health_check()` never falls back to unauthenticated `list_tools()`.
  - **Limitation (honest disclosure):** On the upstream server itself, an absent or blank (`""`, `",,"`) `X-MCP-Tools` header leaves all 16 operator-enabled tools visible. `X-MCP-Tools` is strictly defense-in-depth and does **not** replace AegisOps's approval service, identity/account binding, or `validate_tool_call()` argument pinning (`action="create"`).
- **Token-validation cache trade-off (`WORKSPACE_MCP_TOKEN_VALIDATION_CACHE_TTL`):** Defaults to `0` (disabled / strictest instant revocation) in `docker-compose.yml`, paired with `WORKSPACE_MCP_TOKEN_VALIDATION_WORKERS=8` (raised from upstream default `4` after EXP-19 showed `0` rejections on 5-way and 8-way bursts vs `10` rejections at `W=4`). Upstream (`auth/external_oauth_provider.py`) caches validated identities keyed by `sha256(token)` (never raw tokens), capped at `300s` and `10,000` entries, and never caches invalid tokens. Identical-workload benchmarking (EXP-18) confirmed:
  - At `TTL=0` with upstream default 4 workers, each `list_tools()` session triggered 2 Google `userinfo` calls (`avg=691.75ms`, `p50=673.76ms`, `p95=825.01ms`) and a 5-way concurrent burst shed 1 legitimate request (`4/5` succeeded).
  - At `TTL=30`, warm latency dropped to `15.84ms` (`1` `userinfo` call, `5/5` burst succeeded in `52.92ms`), **but** mock-verified container testing proved a revoked token continues to be accepted until TTL expiry (`revoked_served_during_ttl=true`, `revoked_rejected_after_ttl=true`).
