# Implementation plan & milestone status

| Milestone | Status | Notes |
|---|---|---|
| M1: Audit AegisOps scaffold & both references | Done | Recorded factual source-code findings in `docs/SOURCE_REVIEW.md`. |
| M2: Source mapping, compatibility, security design | Done | Updated `docs/SOURCE_MAPPING.md`, `docs/THIRD_PARTY_NOTICES.md`, `docs/SECURITY_AND_APPROVAL.md`. |
| M3: FastAPI foundation, config, auth, DB models & migrations | Done | `config.py`, `auth/security.py`, `auth/oauth.py`, `storage/db.py`, `storage/crypto.py`, `storage/audit.py`, `storage/checkpointer.py`, `alembic/`. |
| M4: Real MCP client, allowlist, Sense & See layers | Done | `connect/allowlist.py`, `connect/workspace_mcp.py`, `sense/`, `see/`. |
| M5: LangGraph workflow & conflict-aware planner | Done | `think/state.py`, `think/planner.py`, `think/graph.py`. |
| M6: Persistent action-specific approval & executor | Done | `approval/models.py`, `approval/service.py`, `act/dispatcher.py`. |
| M7: Streamlit UI & authenticated API wiring | Done | `experience/api_routes.py`, `experience/streamlit_app.py`, `main.py`. |
| M8: Unit, integration, security tests & benchmark | Done | 53 fast SQLite/unit/security/UI tests + 3 real PostgreSQL 16 tests + opt-in live test suite + p50/p95/p99 contention benchmark. |
| M9: Docker, Compose, CI/CD, Render blueprint & docs | Done (local config) | `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `render.yaml`, `.github/workflows/ci.yml` (now includes real PG16 CI job), `deploy/README.md`. |
| M10: Critical engineering review & hardening | Done (verified locally; Docker/live/cloud still pending) | Added `ES256` gateway JWT issuer/JWKS/verifier, account-change execution block, PostgreSQL `FOR UPDATE` + `IntegrityError` safety, deterministic post-plan policy checks, HTTP 503 `/ready`, Streamlit `AppTest` smoke test, and real PG16 verification. |
| M11: Security closure, token architecture & deployment independence | Done (verified locally; CI/live/cloud still pending) | Single-store stateless delegated token mode (`EXTERNAL_OAUTH21_PROVIDER=true`), `drive.readonly` eliminated by disabling `list_spreadsheets`, fail-closed `validate_granted_scopes()`, DB-backed distributed `gateway_jti_replays` (Alembic `0002`), decoupled Compose/Render configs from local reference paths, and `deploy/LIVE_GOOGLE_TEST_SETUP.md`. |
| M12: Docker, MCP image & local Compose verification | Done (verified locally; GH push/live/cloud pending) | Verified & pinned `ghcr.io/taylorwilsdon/google_workspace_mcp:2.10.2@sha256:e245aad8...`, built `aegisops:local`, fixed MCP `/health` readiness probe, verified all 4 Compose services healthy, private networking, restarts, PG reconnect, logout revocation, and clean image contents. |
| M12.1: Workspace tool audit & approval-boundary verification | Done (verified locally; live Google/cloud pending) | Confirmed `manage_event(action="create")` creates events with `manage_calendar` disabled; removed `list_spreadsheets` from `READ_ONLY_TOOLS` & `retriever.py`; blocked mutation-only args (`event_id`/`response`/`rsvp_comment`/`draft_id`/`clear_fields`); fresh 67/67 fast + 4/4 PG16 tests pass. |

## External / manual prerequisites still required for live deployment

1. **Google Cloud Console OAuth 2.0 credentials** (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, registered redirect URI).
2. **LLM API key** (`OPENAI_API_KEY`) for OpenAI structured planning (optional in offline/dev mode).
3. **Live PostgreSQL database** (for production persistence + `AsyncPostgresSaver` checkpointing).
4. **Live remote cloud deployment** (Render/Railway) and remote `/health` + `/ready` verification.
5. **Final reference cleanup:** Only after live verification and backup confirmation should `google_workspace_mcp-main/` and `Google-Workspace-Agent-main/` be removed (note `workspace-mcp` is currently referenced by `docker-compose.yml` / `render.yaml` build context; switch to pinned upstream Git ref/image before deleting).
