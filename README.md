# AegisOps

**AegisOps** is a human-approved, tool-using AI agent for Google Workspace operations built by Anany Tripathi.

## Implemented MVP workflow

`Streamlit / API → Sense → See (read-only MCP) → Think (LangGraph) → Proposal Persistence → Human Approval (Approve / Edit / Reject) → Act (allowlisted executor) → Redacted Audit`

Capabilities:
1. Authenticated user accounts (`scrypt` password hashing, pinned `HS256` JWTs with revocable DB sessions).
2. Least-privilege Google OAuth 2.0 flow with PKCE (`S256`), single-use CSRF `state`, Fernet-encrypted token storage at rest, refresh, and revocation.
3. Bounded, parallel read-only retrieval across Google Sheets, Gmail, and Google Calendar via a `ReadOnlyToolGuard` over the Workspace MCP client boundary.
4. LangGraph `StateGraph` orchestration with durable `interrupt(...)` approval pause and zero write tools exposed to the planner.
5. Server-enforced, action-specific approval lifecycle:
   - Exact normalized parameter preview + canonical SHA-256 hash + version + TTL expiry + unique idempotency key.
   - `APPROVE` authorizes only that single action and hash.
   - `EDIT` marks the old proposal `superseded` and creates a new version requiring fresh approval.
   - `REJECT` permanently blocks execution.
   - Atomic single-use compare-and-swap claim blocks replays and duplicate executions.
6. Strict executor mapping (`save_gmail_draft` → `draft_gmail_message` pinned to `action="create"`, `create_calendar_event` → `manage_event` pinned to `action="create"`). Email sending, sheet writes, and event updates/deletes are disabled.
7. Append-only audit trail with recursive secret/token/body redaction and correlation IDs.
8. Docker, Docker Compose (private internal MCP network), Alembic migrations, GitHub Actions CI, and Render Blueprint (`render.yaml`).

## Quick start (local development)

```bash
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -e ".[dev,ui]"
cp .env.example .env
```

For local testing without live Google OAuth credentials, set `WORKSPACE_MCP_MODE=mock` in `.env` (forbidden in staging/production).

```bash
# Run API
uvicorn aegisops.main:app --reload

# Run Streamlit UI (separate terminal)
streamlit run src/aegisops/experience/streamlit_app.py

# Lint & test
ruff check src tests
pytest -v
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — system layers, trust boundaries, MVP action policy.
- [docs/SECURITY_AND_APPROVAL.md](docs/SECURITY_AND_APPROVAL.md) — approval state machine, OAuth scopes, secrets, prompt-injection defense.
- [docs/SOURCE_REVIEW.md](docs/SOURCE_REVIEW.md) — factual audit of both upstream reference repositories.
- [docs/SOURCE_MAPPING.md](docs/SOURCE_MAPPING.md) — file-by-file provenance decisions.
- [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) — MIT copyright notices and runtime dependency licenses.
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) — milestone status and remaining live prerequisites.
- [docs/EXPERIMENT_LOG.md](docs/EXPERIMENT_LOG.md) — verified test and benchmark runs.
- [deploy/README.md](deploy/README.md) — Docker Compose, Render, migrations, health checks, rollback.
- [deploy/LIVE_GOOGLE_TEST_SETUP.md](deploy/LIVE_GOOGLE_TEST_SETUP.md) — dedicated Google test account setup for opt-in `-m live` verification.

## Temporary reference repositories

`./google_workspace_mcp-main/` and `./Google-Workspace-Agent-main/` remain in the workspace root only as reference/sidecar sources during development. `src/aegisops/` contains zero imports from either folder, and `.dockerignore` excludes them from the AegisOps image build. Do not remove them until separate backups are confirmed and live deployment checks pass.
