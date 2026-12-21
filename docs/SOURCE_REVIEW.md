# Review of the two uploaded upstream repositories

Updated from direct source-code inspection of the extracted directories present in the workspace root (`./google_workspace_mcp-main/` and `./Google-Workspace-Agent-main/`). Note that the reference directories sit directly under the repository root rather than under `AegisOps-References/`; they are preserved untouched during development and excluded from runtime imports and Docker builds.

## 1. `google_workspace_mcp-main` (v2.10.2)

### Verified capabilities

- Separate MCP server with service modules for Gmail, Sheets, Calendar, and other Workspace services (`main.py`, `core/server.py`, `core/tool_registry.py`).
- Tool registry and tiered loading in `core/tool_tiers.yaml` and `core/tool_tier_loader.py` (supports `--tools`, `--tool-tier`, `--disabled-tools`, `--read-only`, `--permissions`, and env equivalents `WORKSPACE_MCP_PERMISSIONS`, `WORKSPACE_MCP_DISABLED_TOOLS`).
- Supports `stdio` and `streamable-http` transports (`--transport streamable-http`).
- Trusted-gateway identity assertion verification in `auth/gateway_identity.py` (JWKS-verified JWT header, pinned algorithms, required `exp` and `aud`, canonical lowercased email, fail-closed on invalid token) — paired with `src/aegisops/auth/gateway.py` (ES256/JWKS + PostgreSQL `gateway_jti_replays`).
- Per-request toolset restriction via `core/toolset_header_middleware.py` (`X-MCP-Tools` / `X-MCP-Toolsets`, registered at `core/server.py:608`) — cannot re-enable operator-disabled tools.
- OAuth query-string access-log redaction in `core/log_formatter.py` (`RedactAccessLogQueryFilter`), whose principle AegisOps adapted into `src/aegisops/quality/policies.py`.
- Stateless external OAuth 2.1 Resource Server (`auth/external_oauth_provider.py`): validates `ya29.*` bearer tokens via Google `userinfo`, optional bounded in-memory identity cache keyed by `sha256(token)` (`WORKSPACE_MCP_TOKEN_VALIDATION_CACHE_TTL`, default `0`, max `300s`). Note: default `WORKSPACE_MCP_TOKEN_VALIDATION_WORKERS=4` uses a non-blocking semaphore and sheds concurrent uncached bursts above 4 simultaneous validations (`4/5` burst succeeded at `TTL=0` in EXP-18).
- OAuth 2.1 / trusted-gateway schema behavior (`auth/service_decorator.py:147-153, 808-812`): `_user_email_is_managed()` strips `user_google_email` from all registered FastMCP tool schemas and derives identity from the verified bearer token; read tools return formatted plain-text strings rather than JSON lists/dicts.
- Exact verified MVP tool names and key parameters:
  - **Sheets (read-only):**
    - `list_spreadsheets(user_google_email, max_results=25, page_token=None, corpora=None, drive_id=None)`
    - `get_spreadsheet_info(user_google_email, spreadsheet_id)`
    - `read_sheet_values(user_google_email, spreadsheet_id, range_name='A1:Z1000', include_hyperlinks=False, include_notes=False, include_formulas=False, include_smart_chips=False, include_validation=False)` — note upstream clamps oversized ranges to 1000 rows.
  - **Gmail (read-only):**
    - `search_gmail_messages(query, user_google_email, page_size=10, page_token=None, include_headers=False, group_by_thread=False)`
    - `get_gmail_message_content(message_id, user_google_email, body_format='text', full=False, format='full', include_headers=True, include_links=False, page_offset=None, page_size=20000, expected_sha256=None)`
    - `get_gmail_messages_content_batch(message_ids, user_google_email, format='full', body_format='text', include_links=False)`
  - **Calendar (read-only):**
    - `list_calendars(user_google_email, max_results=None, page_token=None)`
    - `get_events(user_google_email, calendar_id='primary', event_id=None, time_min=None, time_max=None, max_results=25, query=None, detailed=False, include_attachments=False, single_events=True, page_token=None, event_types=None, order_by=None)`
    - `query_freebusy(user_google_email, time_min, time_max, calendar_ids=None, group_expansion_max=None, calendar_expansion_max=None)`
  - **Gmail (approval-gated write):**
    - `draft_gmail_message(user_google_email, subject=None, body=None, body_format='plain', ..., to=None, cc=None, bcc=None, thread_id=None, action='create', ...)` — note it supports `create`, `update`, `list`, `delete`. AegisOps pins `action='create'`.
  - **Calendar (approval-gated write):**
    - `manage_event(user_google_email, action, summary=None, start_time=None, end_time=None, event_id=None, calendar_id='primary', description=None, location=None, attendees=None, timezone=None, ...)` — note it supports `create`, `update`, `delete`, `move`, `rsvp`. AegisOps pins `action='create'`.

### Critical security findings from source inspection

1. **`core` tier is NOT read-only (`core/tool_tiers.yaml`):**
   - `gmail.core` includes `send_gmail_message`.
   - `sheets.core` includes `create_spreadsheet` and `modify_sheet_values`.
   - `calendar.core` includes write-capable `manage_event`.
   - `draft_gmail_message` and `query_freebusy` live in `extended`, not `core`.
2. **Cumulative Gmail permissions hazard (`auth/permissions.py` + `auth/scopes.py`):**
   - `SERVICE_PERMISSION_LEVELS["gmail"]` orders levels cumulatively: `readonly -> organize -> drafts -> send -> full`.
   - Requesting `gmail:drafts` implicitly includes `organize` (`gmail.modify`). In `auth/scopes.py`, `SCOPE_HIERARCHY` maps `gmail.modify` as covering `gmail.readonly`, `gmail.send`, `gmail.compose`, and `gmail.labels`!
   - **Mitigation:** Configure upstream MCP using `+` union syntax: `WORKSPACE_MCP_PERMISSIONS="gmail:readonly+drafts sheets:readonly calendar:full"` (grants only `gmail.readonly` + `gmail.compose`, omitting `gmail.modify` and `gmail.send`).
3. **Upstream `sheets:readonly` bundles `drive.readonly` (`auth/permissions.py:92`):**
   - `SERVICE_PERMISSION_LEVELS["sheets"]` maps `readonly` to `[SHEETS_READONLY_SCOPE, DRIVE_READONLY_SCOPE]`.
   - **Mitigation:** Because AegisOps owns the OAuth consent flow (`GOOGLE_MVP_SCOPES` in `src/aegisops/config.py`) and passes delegated access tokens directly to stateless `workspace-mcp` (`EXTERNAL_OAUTH21_PROVIDER=true`), user tokens never request `drive.readonly`, and `list_spreadsheets` is explicitly disabled.
4. **No create-only Calendar permission level (`auth/permissions.py`):**
   - Calendar only has `readonly` (`calendar.readonly`) and `full` (`calendar` + `calendar.events`).
   - **Mitigation:** Enforce `action="create"` strictly server-side inside `aegisops/act/dispatcher.py` and `aegisops/connect/allowlist.py`; never expose `manage_event` to the planner.
4. **Legacy `streamable-http` has no built-in MCP auth provider (`main.py`):**
   - `resolve_bind_host_for_transport()` defaults to `127.0.0.1` and warns that legacy mode has no MCP-level auth provider.
   - **Mitigation:** Keep MCP strictly on a private internal network/loopback; in production use `MCP_ENABLE_OAUTH21=true` or trusted-gateway JWT verification (`auth/gateway_identity.py`).
5. **Docker port & dependency notes (`Dockerfile`, `pyproject.toml`):**
   - Upstream uses `python:3.13-slim`, `fastmcp>=4.1.2`, `mcp>=2.2.0` constraint, `cryptography>=50.0.0`, `pyjwt>=2.15.0`, and exposes port `8000` (configurable via `PORT`). Map to internal port `8001` in AegisOps Compose to avoid collision with AegisOps FastAPI (`8000`).

### AegisOps decision

Run `google_workspace_mcp` as an isolated, private, version-pinned (`2.10.2`) sidecar service with least-privilege permissions (`gmail:readonly+drafts sheets:readonly calendar:full`) and explicit `WORKSPACE_MCP_DISABLED_TOOLS` blocking `send_gmail_message`, `modify_sheet_values`, `create_spreadsheet`, `manage_calendar`, `modify_gmail_message_labels`, `batch_modify_gmail_message_labels`, `manage_gmail_label`, `manage_gmail_filter`, `manage_out_of_office`, and `manage_focus_time`. AegisOps accesses it exclusively through `src/aegisops/connect/workspace_mcp.py`.

## 2. `Google-Workspace-Agent-main` (v0.1.0)

### Useful patterns studied

- Typed orchestrator state and structured routing schemas (`src/agents/orchestrator/setup.py`).
- FastAPI SSE/streaming and modular router structure (`src/api/chat_router.py`).
- Async worker execution pattern and retry/backoff decorator concept (`src/agents/utils.py`).
- Streamlit UI organization (`src/streamlit_ui/`).
- Unit, integration, and guardrail/safety evaluation ideas (`test/`, `src/evaluation_notebooks/`).

### Critical security & reliability defects (DO NOT COPY)

1. **Weak JWT / API key auth (`src/api/auth.py`):**
   - Encodes a static `"sub": "DMS"` with default expiration `timedelta(weeks=100)`.
   - Calls `jwt.decode(api_key, self.secret)` without pinning `algorithms=`.
2. **Client-supplied identity (`src/api/chat_router.py`):**
   - Accepts `username` directly inside `ChatRequest` JSON body and uses it for `user_id` and `thread_id`. Any caller can impersonate another user.
3. **Fail-open guardrails (`src/api/validations.py`):**
   - Catches exceptions from `UnusualPrompt` and `LlamaGuard7B` and silently returns `SaveInput(safe=True, error_message="")`.
4. **Plaintext credential storage & sensitive logging (`src/google_service/storage.py`):**
   - Stores OAuth credentials as plaintext JSON in a SQLite `kv` table and logs key names via `logger.info`.
5. **Missing OAuth CSRF `state` (`src/google_service/consent_flow.py`):**
   - Builds Google OAuth URL with PKCE S256 but omits the `state` parameter.
6. **Overbroad OAuth scopes & hardcoded timezone (`src/utils/config.py`):**
   - Requests `https://mail.google.com/` (full Gmail access including send/delete) and `https://www.googleapis.com/auth/calendar`.
   - Hardcodes `TIMEZONE = pytz.timezone("Europe/Paris")`.
7. **Blocking async checkpointer wrapper (`src/agents/utils.py`):**
   - `PostgresSaverCustom` calls synchronous `PostgresSaver.get_tuple/put/put_writes` directly inside `async def` methods, blocking the FastAPI event loop.
8. **Direct Google API workers (`src/agents/emails/`, `src/agents/calendar/`, `src/agents/contacts/`):**
   - Bypass any MCP boundary and lack action-specific human approval interrupts.

### AegisOps decision

Do NOT import or copy runtime modules from `Google-Workspace-Agent-main`. Implement AegisOps' own compact LangGraph workflow, server-enforced approval gate, Fernet-encrypted token store, CSRF-protected PKCE OAuth flow, pinned HS256 JWT + revocable session auth, fail-closed input safety checks, and non-blocking async persistence.

## 3. Dependency compatibility summary

- AegisOps requires `>=3.12,<3.14` (local environment has Python 3.13.13 and 3.12.15, plus `uv 0.11.32`).
- `google_workspace_mcp-main` requires `>=3.11` (Docker uses `3.13-slim`), `fastmcp>=4.1.2`, `pyjwt>=2.15.0`, `cryptography>=50.0.0`.
- `Google-Workspace-Agent-main` pins older `langchain-core<0.4.0`, `langgraph^0.4.8`, `cryptography^45.0.7`, `python-jose^3.5.0`. Because AegisOps does NOT import it, we avoid dependency conflicts and use `pyjwt` (matching upstream MCP) instead of `python-jose`, plus `cryptography` (Fernet + HKDF) and SQLAlchemy 2.0 + Alembic.
