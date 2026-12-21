# Upstream-to-AegisOps source mapping

This document records the exact provenance decision (**use as external service**, **adapt pattern**, **reference only**, **reimplement**, or **exclude**) for every inspected component in the two temporary upstream reference directories located at `./google_workspace_mcp-main/` and `./Google-Workspace-Agent-main/`.

## Google Workspace MCP (`./google_workspace_mcp-main/`, v2.10.2, MIT)

| Upstream path | Decision | AegisOps destination / rationale |
|---|---|---|
| `gmail/gmail_tools.py`, `gsheets/sheets_tools.py`, `gcalendar/calendar_tools.py` | Use via isolated MCP service | Never copied into `src/aegisops`. Invoked strictly through `src/aegisops/connect/workspace_mcp.py` using verified tool names and schemas (`read_sheet_values`, `get_spreadsheet_info`, `search_gmail_messages`, `get_gmail_message_content`, `get_gmail_messages_content_batch`, `list_calendars`, `get_events`, `query_freebusy`, `draft_gmail_message`, `manage_event`). `list_spreadsheets` is intentionally blocked (`BLOCKED_TOOLS` + `WORKSPACE_MCP_DISABLED_TOOLS`) to eliminate `drive.readonly`. Plain-text v2.10.2 output parsers are implemented independently in `src/aegisops/see/retriever.py` and `src/aegisops/act/dispatcher.py`. |
| `auth/permissions.py`, `auth/scopes.py` | Configure & reference | Informed our finding that `gmail:drafts` cumulatively implies `gmail.modify`/`gmail.send`, and that `sheets:readonly` bundles `drive.readonly` upstream (`permissions.py:92`). Configured upstream via `WORKSPACE_MCP_PERMISSIONS="gmail:readonly+drafts sheets:readonly calendar:full"`; AegisOps eliminates `drive.readonly` on user tokens by owning the OAuth consent flow (`GOOGLE_MVP_SCOPES` in `src/aegisops/config.py`) and disabling `list_spreadsheets`. |
| `auth/gateway_identity.py` | Adapt / pair implementation | Pattern of pinned JWT algorithms, required `exp`/`aud`, canonical lowercased email, and fail-closed verification pairs with `src/aegisops/auth/gateway.py` (ES256/JWKS + PostgreSQL `gateway_jti_replays`). |
| `auth/external_oauth_provider.py` | Use via isolated MCP service + evaluate | Active in stateless `EXTERNAL_OAUTH21_PROVIDER=true` mode for `ya29.*` bearer validation. Keyed by `sha256(token)` (never raw tokens), monotonic expiry, capped at 300s (`WORKSPACE_MCP_TOKEN_VALIDATION_CACHE_TTL`, default `0` for strictest revocation). Verified in EXP-18 (default 4-worker pool sheds 5-way uncached burst; non-zero TTL carries up to TTL-second revocation lag). |
| `auth/service_decorator.py` (`_user_email_is_managed`) | Match protocol semantics | Confirmed OAuth 2.1 and trusted-gateway modes strip `user_google_email` from tool schemas. `src/aegisops/connect/workspace_mcp.py` validates `user_google_email == actor_google_email` locally before omitting it on the wire. |
| `core/toolset_header_middleware.py` | Use via isolated MCP service | Registered by default (`core/server.py:608`). `src/aegisops/connect/workspace_mcp.py` sends `X-MCP-Tools` on every call: strictly `READ_ONLY_TOOLS` on See/Think reads, and the single approved write tool (`draft_gmail_message` or `manage_event`) on Act execution. Verified in EXP-17 (note: absent/blank header leaves all 16 operator-enabled tools visible, so this is defense-in-depth alongside AegisOps approval/allowlist checks). |
| `core/log_formatter.py` (`RedactAccessLogQueryFilter`) | Adapt pattern (P0) | Adapted query-string scrubbing principle into `RedactAccessLogQueryFilter` and `install_access_log_filters()` in `src/aegisops/quality/policies.py` (called in `configure_logging()` and FastAPI `lifespan`) so OAuth callback `code`/`state` never reach `uvicorn.access` logs. |
| `core/portable_schema_middleware.py` | Active upstream / future reference | Registered by default (`core/server.py:622`). Strips `null` unions and `const` for Gemini function-calling compatibility. Not directly needed for OpenAI MVP. |
| `core/telemetry.py` | Evaluate (deferred P2) | Opt-in OpenTelemetry OTLP bootstrap with PII-gated attributes. Deferred past M13C.2. |
| `core/utils.py`, `core/api_enablement.py` | Active upstream / future reference (P2) | Runs inside `workspace-mcp` returning HTTP/quota/API-disabled hints. Typed client-side classification deferred past M13C.2. |
| `core/http_utils.py` | Future reference (P3) | SSRF-safe async HTTP fetcher; relevant only if AegisOps later adds URL attachment/webhook fetching. |
| `core/valkey_storage.py` | Deferred | Not needed while MCP runs stateless and AegisOps uses PostgreSQL `gateway_jti_replays`. |
| `core/tool_tiers.yaml`, `core/tool_tier_loader.py` | Verify & override | Confirmed `core` tier is NOT read-only. Overridden by explicit `WORKSPACE_MCP_DISABLED_TOOLS` and AegisOps' server-side allowlist in `src/aegisops/connect/allowlist.py`. |
| `main.py` | Configure as sidecar | Run with `--transport streamable-http` on a private network/loopback port `8001`. |
| `Dockerfile`, `docker-compose.yml` | Adapt deployment pattern | Non-root user, healthcheck, internal port mapping used in AegisOps root `docker-compose.yml` (adapted so MCP is NOT published publicly). |
| `gdrive`, `gdocs`, `gslides`, `gforms`, `gtasks`, `gchat`, `gcontacts`, `gsearch`, `gappsscript` | Exclude from MVP | Out of scope for Sheets/Gmail/Calendar MVP. |
| `.github/`, `helm-chart/`, plugin manifests, `assets/` | Exclude | Belong to upstream MCP distribution. |
| `LICENSE` | Preserve notice | Recorded in `docs/THIRD_PARTY_NOTICES.md`. |

## Google Workspace Agent (`./Google-Workspace-Agent-main/`, v0.1.0, MIT)

| Upstream path | Decision | AegisOps destination / rationale |
|---|---|---|
| `src/agents/orchestrator/setup.py` | Adapt concept | Typed workflow state and Pydantic planning schemas reimplemented in `src/aegisops/think/state.py` and `src/aegisops/think/planner.py` (with zero write tools attached to planner). |
| `src/agents/orchestrator/core.py`, `graph.py` | Reimplement independently | `src/aegisops/think/graph.py` implements an AegisOps-specific LangGraph `StateGraph` with explicit approval interrupt/resume and strict read/write boundary. |
| `src/agents/utils.py` | Reject blocking wrapper; adapt retry concept | Did NOT copy `PostgresSaverCustom` (sync calls in async methods). Implemented proper async-safe checkpointer factory in `src/aegisops/storage/checkpointer.py` and bounded jittered retry (read-only calls only) in `src/aegisops/connect/workspace_mcp.py`. |
| `src/api/auth.py` | Reject | Static `"sub": "DMS"`, 100-week expiry, unpinned JWT algorithm. Replaced by `src/aegisops/auth/security.py` (pinned HS256, short-lived revocable DB sessions, scrypt password hashing). |
| `src/api/chat_router.py` | Reference UX events only; reject identity model | Never trusts `username` in body JSON. Identity derived strictly from authenticated session in `src/aegisops/experience/api_routes.py`. |
| `src/api/validations.py` | Reject fail-open logic | Implemented fail-closed request validation and prompt-injection defenses in `src/aegisops/quality/policies.py`. |
| `src/google_service/storage.py` | Reject | Plaintext SQLite JSON token store. Replaced by Fernet-encrypted `workspace_tokens` table in `src/aegisops/storage/db.py` + `src/aegisops/storage/crypto.py`. |
| `src/google_service/consent_flow.py` | Reject missing CSRF state; adapt PKCE S256 concept | Implemented CSRF `state` (single-use DB-backed) + PKCE S256 + least-privilege scopes + revocation in `src/aegisops/auth/oauth.py`. |
| `src/agents/emails/`, `calendar/`, `contacts/`, `search/`, `dates/` | Exclude | Direct Google API calls bypass MCP and approval boundary. |
| `src/streamlit_ui/` | Reference only; reimplement | `src/aegisops/experience/streamlit_app.py` talks exclusively to the authenticated AegisOps FastAPI backend and displays exact parameters, hashes, versions, and Approve/Edit/Reject controls. |
| `src/utils/config.py` | Reject defaults | Hardcoded `Europe/Paris` and `mail.google.com` scope. Replaced by per-user timezone and strict least-privilege scopes in `src/aegisops/config.py`. |
| `test/`, `src/evaluation_notebooks/` | Adapt test ideas | Implemented comprehensive unit, integration, security, and latency benchmark suite under `tests/`. |
| `LICENSE` | Preserve notice | Recorded in `docs/THIRD_PARTY_NOTICES.md`. |

## Runtime code independence

Zero verbatim modules from `Google-Workspace-Agent-main/` and zero runtime imports from either reference directory exist inside `src/aegisops/`. AegisOps communicates with `google_workspace_mcp` v2.10.2 solely as a pinned, private, stateless external MCP server over Streamable HTTP (with small MIT-attributed security-pattern adaptations such as `RedactAccessLogQueryFilter` in `src/aegisops/quality/policies.py`).
