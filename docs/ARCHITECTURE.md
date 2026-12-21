# AegisOps architecture

## End-to-end workflow

```mermaid
flowchart TD
    U[Authenticated user request] --> S[Sense: validate and normalize]
    S --> V[See: bounded read-only Sheets, Gmail, Calendar]
    V --> T[Think: LangGraph StateGraph plans typed proposals]
    T --> P[Persist proposals + LangGraph interrupt]
    P -->|Reject| R[Mark permanently rejected]
    P -->|Edit| E[Supersede old version; create v+1 pending]
    E --> P
    P -->|Approve| X[Act: atomic claim + hash check + allowlisted MCP write]
    X --> A[Append-only redacted audit + return outcome]
    R --> A
```

## Module layout (`src/aegisops/`)

- **`auth/`**: Pinned `HS256` JWT + revocable DB sessions (`security.py`) and PKCE (`S256`) + single-use CSRF `state` Google OAuth 2.0 flow (`oauth.py`).
- **`connect/`**: Strict server-side tool allowlist (`allowlist.py`), `StreamableHTTPWorkspaceMCPClient` (`fastmcp.Client` with timeouts, concurrency semaphore, and jittered read-only retries), `ReadOnlyToolGuard`, and `MockWorkspaceMCPClient` (`workspace_mcp.py`).
- **`sense/`**: `UserRequest` (ignores body-supplied `user_id`), `IdentityContext` (server-verified only), `NormalizedIntent`, URL/range extraction, timezone validation (`models.py`, `intake.py`).
- **`see/`**: Parallel bounded retrieval over Sheets TSV, Gmail search/batch, Calendar events + freebusy (`context.py`, `retriever.py`). All external text is sanitized and tagged untrusted.
- **`think/`**: `AegisState` (`state.py`), single-call structured `WorkflowPlanner` with deterministic offline fallback (`planner.py`), and LangGraph `StateGraph` with `interrupt(...)` (`graph.py`).
- **`approval/`**: Strict Pydantic parameter contracts (`GmailDraftParams`, `CalendarEventParams`), canonical SHA-256 hashing (`models.py`), and persistent `ApprovalService` state machine (`service.py`).
- **`act/`**: `ActionDispatcher` — the ONLY module allowed to call `allow_writes=True` on the MCP client (`dispatcher.py`). Maps `save_gmail_draft` → `draft_gmail_message(action="create")` and `create_calendar_event` → `manage_event(action="create")`.
- **`storage/`**: SQLAlchemy 2.0 models and pooled engine (`db.py`), Fernet/HKDF + scrypt + canonical JSON hashing (`crypto.py`), append-only redacted `AuditLogger` (`audit.py`), async-safe LangGraph checkpointer factory (`checkpointer.py`).
- **`quality/`**: Active prompt-injection detection, untrusted-data framing, fail-closed request validation, secret/PII JSON log redaction (`policies.py`), and in-process latency/counter registry (`metrics.py`).
- **`experience/`**: Authenticated FastAPI routers (`api_routes.py`), app factory (`src/aegisops/main.py`), and Streamlit approval UI (`streamlit_app.py`).

## MVP action policy

| Action | Tool | Policy |
|---|---|---|
| Read Sheet range / metadata | `read_sheet_values`, `get_spreadsheet_info` | Allowed read-only after auth (`list_spreadsheets` blocked to avoid `drive.readonly`) |
| Search / read Gmail | `search_gmail_messages`, `get_gmail_message_content`, `get_gmail_messages_content_batch` | Allowed read-only after auth |
| Read Calendar / availability | `list_calendars`, `get_events`, `query_freebusy` | Allowed read-only after auth |
| Save Gmail draft | `draft_gmail_message` (`action="create"`) | Individual human approval required |
| Create Calendar event | `manage_event` (`action="create"`) | Individual human approval required |
| Send Gmail message | `send_gmail_message` | **Blocked** |
| Modify Sheets / labels / filters | `modify_sheet_values`, `modify_gmail_message_labels`, etc. | **Blocked** |
| Update / delete / move / RSVP event | `manage_event` (`action != "create"`) | **Blocked** |

## Single-store token ownership & MCP boundary

AegisOps PostgreSQL (`workspace_tokens`) is the **single authoritative encrypted refresh-token store**. In production (`docker-compose.yml` / `render.yaml`), `workspace-mcp` runs as a **stateless Resource Server** (`MCP_ENABLE_OAUTH21=true`, `EXTERNAL_OAUTH21_PROVIDER=true`, `WORKSPACE_MCP_STATELESS_MODE=true`), holding zero refresh tokens. Per request, AegisOps injects a freshly refreshed short-lived Google access token over `Authorization: Bearer`. For reverse-proxy deployments using `TRUST_GATEWAY_IDENTITY=true`, `src/aegisops/auth/gateway.py` provides `ES256` assertions + JWKS + PostgreSQL-backed `gateway_jti_replays` replay protection.

## Future cross-platform compatibility

The authenticated FastAPI contract (`/auth/*`, `/workspace/*`, `/workflows/*`, `/approvals/*`, `/audit`) is client-agnostic so future macOS, Windows, iOS, Android, Siri Shortcuts, Telegram/WhatsApp, or CRM/ERP clients can reuse the exact same approval and security boundary.
