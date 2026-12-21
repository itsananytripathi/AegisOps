<p align="center">
  <img src="assets/aegisops-banner.svg" alt="AegisOps — Human-Approved AI for Google Workspace" width="100%" />
</p>

<h3 align="center">A server-enforced, human-approved AI agent for Google Workspace operations</h3>

<p align="center">
  <a href="https://github.com/itsananytripathi/AegisOps/actions/workflows/ci.yml">
    <img src="https://github.com/itsananytripathi/AegisOps/actions/workflows/ci.yml/badge.svg?branch=main" alt="AegisOps CI" />
  </a>
  <a href="pyproject.toml">
    <img src="https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white" alt="Python 3.12 | 3.13" />
  </a>
  <a href="pyproject.toml">
    <img src="https://img.shields.io/badge/version-0.1.0-0EA5E9" alt="Package version 0.1.0" />
  </a>
  <a href="docs/ARCHITECTURE.md">
    <img src="https://img.shields.io/badge/docs-architecture%20%26%20security-6366F1" alt="Documentation" />
  </a>
</p>

<p align="center">
  <a href="#6-complete-system-architecture">Architecture</a> ·
  <a href="#8-approval-and-execution-model">Approval Model</a> ·
  <a href="#14-local-development-setup">Quick Start</a> ·
  <a href="#16-docker-compose-setup">Docker Compose</a> ·
  <a href="#20-documentation-index">Docs</a> ·
  <a href="https://github.com/itsananytripathi/AegisOps/actions/workflows/ci.yml">CI Runs</a>
</p>

---

> **Deployment status:** Verified locally via Docker Compose, isolated PostgreSQL 16 tests, live Google OAuth + read/draft/event verification against a sandbox account, and GitHub Actions CI (`lint-and-test`, `postgres-verification`, `docker-build`). **No public cloud deployment is live yet** — `http://127.0.0.1:8501/` is a local development address only.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Why AegisOps Exists](#2-why-aegisops-exists)
3. [Problem Statement](#3-problem-statement)
4. [Design Principles](#4-design-principles)
5. [Key Features](#5-key-features)
6. [Complete System Architecture](#6-complete-system-architecture)
7. [End-to-End Workflow](#7-end-to-end-workflow)
8. [Approval and Execution Model](#8-approval-and-execution-model)
9. [Security Architecture](#9-security-architecture)
10. [Google Workspace Integration](#10-google-workspace-integration)
11. [Technology Stack](#11-technology-stack)
12. [Project Directory Structure](#12-project-directory-structure)
13. [Installation Requirements](#13-installation-requirements)
14. [Local Development Setup](#14-local-development-setup)
15. [Environment Variables](#15-environment-variables)
16. [Docker Compose Setup](#16-docker-compose-setup)
17. [Google OAuth Configuration](#17-google-oauth-configuration)
18. [Testing and Verification](#18-testing-and-verification)
19. [API and UI Access (Local Demo)](#19-api-and-ui-access-local-demo)
20. [Documentation Index](#20-documentation-index)
21. [Reference Repository Attribution](#21-reference-repository-attribution)
22. [Current Implementation Status](#22-current-implementation-status)
23. [Known Limitations](#23-known-limitations)
24. [Development Roadmap](#24-development-roadmap)
25. [What I Would Improve Next](#25-what-i-would-improve-next)
26. [What Did Not Work and Lessons Learned](#26-what-did-not-work-and-lessons-learned)
27. [About the Creator](#27-about-the-creator)
28. [Connect With Me](#28-connect-with-me)

---

## 1. Project Overview

**AegisOps** is a human-approved, tool-using AI agent for Google Workspace operations, built by **Anany Tripathi**.

Given a natural-language task such as *"Read pending meetings from my Google Sheet, pull relevant Gmail context, check my Calendar availability, prepare an email draft, and propose a meeting event"*, AegisOps retrieves only the requested read-only context, plans structured action proposals, pauses execution behind a durable **server-enforced human approval gate**, executes only individually approved actions, and writes every decision and outcome to an append-only redacted audit trail.

## 2. Why AegisOps Exists

Most LLM agent demos grant a model direct access to email, calendar, and spreadsheet write APIs. Once untrusted content (an email body, spreadsheet cell, or calendar description) enters the prompt, prompt injection or model hallucination can send an email, leak credentials, or overwrite real schedule data.

AegisOps separates **reading and planning** from **acting**:
- The planner has **zero write tools**.
- Every proposed write is validated by strict Pydantic schemas, hashed with SHA-256, persisted in PostgreSQL/SQLite, and paused behind a LangGraph `interrupt(...)`.
- Only `src/aegisops/act/dispatcher.py` can invoke allowlisted MCP write tools—and only after an atomic single-use approval claim succeeds.

## 3. Problem Statement

How do you let an AI agent automate multi-step Google Workspace workflows (Sheets + Gmail + Calendar) while guaranteeing that:
1. Untrusted Workspace data cannot steer or authorize write operations.
2. One human approval cannot authorize a different action, account, user, or modified parameter payload.
3. Duplicate clicks, concurrent requests, or ambiguous network timeouts cannot create duplicate drafts or events.
4. Refresh tokens never leak to the LLM, frontend, logs, or MCP sidecar.
5. High-risk operations (sending email, editing Sheets, updating/deleting Calendar events) remain strictly disabled at the application and MCP boundary.

## 4. Design Principles

| Principle | How AegisOps enforces it |
|---|---|
| **No approval, no execution** | `ApprovalService.claim_for_execution()` rejects `pending`, `rejected`, `superseded`, and `expired` proposals (`409`/`410`). |
| **Planner write isolation** | `WorkflowOrchestrator` wraps the MCP client in `ReadOnlyToolGuard` before building the LangGraph graph. |
| **Fail closed everywhere** | Invalid OAuth scopes, blank/malformed `X-MCP-Tools` headers, tampered hashes, account changes, and missing production secrets all raise errors instead of degrading silently. |
| **Single-store token ownership** | AegisOps PostgreSQL (`workspace_tokens`, Fernet-encrypted) is the sole refresh-token store; `workspace-mcp` runs stateless with zero refresh tokens. |
| **Minimal MVP surface** | Explicit tool allowlist (8 read-only + 2 create-only write tools); no autonomous email sending, Sheet writes, or Calendar updates/deletes. |
| **Evidence over claims** | Real PostgreSQL 16 tests, live Google sandbox read/write verification, GitHub Actions CI, and honest documentation of remaining limits. |

## 5. Key Features

- **Authenticated FastAPI backend:** `scrypt` password hashing, pinned `HS256` JWTs backed by revocable `user_sessions` DB rows, CORS allowlist, security response headers, and `no-store` caching on auth/approval/workspace routes.
- **Least-privilege Google OAuth 2.0 + PKCE (`S256`):** Single-use DB-backed CSRF `state`, fail-closed `validate_granted_scopes()`, Fernet/HKDF-SHA256 encryption at rest, refresh, and revocation.
- **Bounded parallel context retrieval:** Concurrent reads across Google Sheets, Gmail, and Calendar with untrusted-data framing (`<untrusted_workspace_data>`), injection-signature detection, and explicit error propagation (failed reads are never disguised as empty results).
- **LangGraph `StateGraph` orchestration:** Structured planning with OpenAI (`OPENAI_API_KEY`) or deterministic offline fallback, persistent checkpointing (`AsyncPostgresSaver` on PostgreSQL), and `interrupt(...)` approval pauses.
- **Action-specific human approval:** Approve, Edit (supersedes old version and creates `version + 1` in `pending`), or Reject per individual action with canonical SHA-256 hash verification, TTL expiry, and unique idempotency keys.
- **Defense-in-depth MCP isolation:** Private stateless `google_workspace_mcp` v2.10.2 sidecar pinned by immutable OCI digest, explicit `WORKSPACE_MCP_DISABLED_TOOLS`, and per-request `X-MCP-Tools` header narrowing (strictly read-only for See/Think; single approved write tool for Act).
- **Append-only redacted audit trail & log hygiene:** `AuditLogger`, `RedactingJsonFormatter`, and `RedactAccessLogQueryFilter` scrub tokens, JWTs, `Authorization:` headers, OAuth callback query strings (`code`, `state`, `id_token`), and email bodies.
- **Streamlit approval UI:** Authenticated workspace connection, natural-language task submission, read-error visibility, exact parameter/hash preview, Approve / Edit / Reject controls with deterministic context-scoped widget keys, and audit inspection.

---

## 6. Complete System Architecture

### 6.1 End-to-End Pipeline & Approval Branching

```mermaid
flowchart TD
    U[User] --> UI["Streamlit UI / FastAPI API"]
    UI --> AUTH["User Authentication\n(HS256 JWT + revocable DB session)"]
    AUTH --> OAUTH["Google OAuth 2.0 + PKCE S256\n(single-use CSRF state)"]
    OAUTH --> TOK[("Encrypted PostgreSQL\nToken Store (Fernet/HKDF)")]

    AUTH --> SENSE["Sense: Validate & Normalize\n(UserRequest -> NormalizedIntent)"]
    SENSE --> GUARD["ReadOnlyToolGuard\n(X-MCP-Tools: 8 read-only tools;\nno write tools attached)"]
    TOK -. "short-lived Bearer ya29.*" .-> GUARD
    GUARD --> MCP_R["Private workspace-mcp\n(stateless v2.10.2)"]
    MCP_R --> GWS_R["Google Sheets / Gmail /\nCalendar (read-only)"]
    GWS_R --> CTX["Context Processing\n(sanitize + untrusted framing +\ninjection warnings)"]

    CTX --> GRAPH["LangGraph StateGraph\n(checkpointer + interrupt)"]
    GRAPH --> PLAN["Planner\n(OpenAI structured or deterministic;\nzero write tools)"]
    PLAN --> POL["Deterministic Policy Validation\n(secrets, BCC, caps, flagged senders)"]
    POL --> PROP[("Persist Action Proposals\n(SHA-256 hash, version, TTL,\nidempotency_key)")]

    PROP --> GATE{"Human Approval Gate\n(per individual action)"}
    GATE -->|"APPROVE"| CLAIM["Atomic Claim (FOR UPDATE + CAS)\nVerify user, account, hash, expiry,\nand idempotency"]
    GATE -->|"EDIT"| SUP["Mark old version superseded;\ncreate version + 1 (pending)"]
    SUP --> PROP
    GATE -->|"REJECT"| REJ["Permanently mark rejected\n(execution blocked: 409)"]

    CLAIM --> DISP["ActionDispatcher\n(ONLY module with allow_writes=True;\nX-MCP-Tools: single approved tool)"]
    DISP --> MCP_W["Allowlisted MCP Write Tools\ndraft_gmail_message(action='create')\nmanage_event(action='create')"]
    MCP_W --> GWS_W["Google Workspace\n(Gmail Draft / Calendar Event)"]
    GWS_W --> RES["Result & Resource ID Verification\n(no blind retry on timeout)"]

    RES --> AUDIT[("Append-Only Redacted\nAudit Log (PostgreSQL)")]
    REJ --> AUDIT
    SUP --> AUDIT
```

### 6.2 Trust Boundaries

```mermaid
flowchart LR
    subgraph Public["Public / Local Client Zone"]
        BROWSER["Browser / Future Clients\n(Streamlit UI :8501)"]
    end

    subgraph AppZone["AegisOps Trusted Boundary"]
        API["FastAPI Backend (:8000)\nAuth, OAuth, Approval Gate,\nLangGraph, ActionDispatcher"]
        DB[("PostgreSQL 16 (:5432, private)\nUsers, Sessions, Encrypted Tokens,\nProposals, Idempotency, Audit,\nCheckpoints, Gateway JTI Replays")]
        API <--> DB
    end

    subgraph PrivateZone["Private Sidecar Zone (no host port)"]
        MCP["workspace-mcp v2.10.2 (:8001)\nStateless External OAuth 2.1 RS\nZero refresh tokens\n11 disabled mutation tools\nX-MCP-Tools narrowing"]
    end

    subgraph External["External Provider"]
        GOOGLE["Google APIs\n(Sheets, Gmail, Calendar,\nOAuth2 / UserInfo)"]
    end

    BROWSER -->|"HTTPS (prod) / HTTP (dev)\nSession Cookie / Bearer JWT"| API
    API -->|"Internal network\nBearer ya29.* (never refresh token)\n+ X-MCP-Tools"| MCP
    API -. "OAuth code exchange &\ntoken refresh only" .-> GOOGLE
    MCP -->|"Outbound HTTPS\nGoogle Workspace API calls"| GOOGLE
```

---

## 7. End-to-End Workflow

| Stage | Operation Type | What happens |
|---|---|---|
| 1. Submit task | Authenticated input | User submits natural-language request (plus optional Sheet URL/ID, Gmail query, date window) via Streamlit or `POST /workflows`. |
| 2. Auth & identity | Server-verified | FastAPI derives `user_id` and `google_account_email` exclusively from the active DB session; any body-supplied `user_id`/`username` is ignored. |
| 3. Read-only retrieval | Read-only MCP | `WorkspaceContextRetriever` queries Sheets (`read_sheet_values`), Gmail (`search_gmail_messages` + `get_gmail_messages_content_batch`), and Calendar (`get_events` + `query_freebusy`) concurrently through `ReadOnlyToolGuard`. |
| 4. Untrusted framing | Safety | All external text is stripped of control characters, scanned for injection indicators, and wrapped in `<untrusted_workspace_data source="...">` tags. Failed reads populate `retrieval_errors` and are never disguised as empty data. |
| 5. Planning & policy | No write tools | LangGraph runs `WorkflowPlanner` (1 structured LLM call or deterministic fallback), then `validate_planned_action_policy()` strips hidden chars, blocks leaked secrets in draft bodies, rejects unrequested BCC, caps proposal count, and flags injection-linked recipients. |
| 6. Proposal persistence | Pending write | Each proposed action is validated (`GmailDraftParams` / `CalendarEventParams`), hashed with canonical SHA-256, assigned a unique `idempotency_key` and TTL (`PROPOSAL_TTL_MINUTES`), saved in `action_proposals`, and paused via `interrupt(...)`. |
| 7. Human review | Preview | UI/API displays exact action type, connected Google account, normalized parameters, version, expiry, and SHA-256 hash. |
| 8. Decision | Human gate | User calls `POST /approvals/{action_id}/decision` with `approve`, `edit`, or `reject` (optionally including `expected_parameters_sha256`). |
| 9. Execution | Approved write | Only `ActionDispatcher.execute_approved_action()` invokes `call_tool(..., allow_writes=True)` with `X-MCP-Tools` pinned to the single approved tool and `action="create"` hardcoded. |
| 10. Verification | Outcome | External resource ID is extracted (`Draft ID:` or `Event ID:` / `calendar/event?eid=...`). Ambiguous timeouts enter `ambiguous_timeout` and never blind-retry. |
| 11. Audit | Append-only | Decisions, blocks, failures, and outcomes are persisted in `audit_events` with correlation IDs and recursive redaction. |

### Capability Matrix

| Category | Capability | Status |
|---|---|---|
| **Read-only** | Read Google Sheets range & metadata (`read_sheet_values`, `get_spreadsheet_info`) | Allowed after auth |
| **Read-only** | Search & read Gmail messages (`search_gmail_messages`, `get_gmail_message_content`, `get_gmail_messages_content_batch`) | Allowed after auth |
| **Read-only** | List calendars, read events, query free/busy (`list_calendars`, `get_events`, `query_freebusy`) | Allowed after auth |
| **Human-approved write** | Create Gmail draft (`draft_gmail_message`, `action="create"`) | Individual approval required |
| **Human-approved write** | Create Calendar event (`manage_event`, `action="create"`) | Individual approval required |
| **Forbidden** | Send Gmail message (`send_gmail_message`) | **Blocked** (app allowlist + MCP disabled tools) |
| **Forbidden** | Modify/create Sheets, list Drive files (`modify_sheet_values`, `create_spreadsheet`, `list_spreadsheets`) | **Blocked** |
| **Forbidden** | Update/delete/move/RSVP Calendar events, manage calendar ACLs/settings (`manage_event` with `action != "create"`, `manage_calendar`) | **Blocked** |

---

## 8. Approval and Execution Model

Every `ActionProposal` record (`action_proposals` table) binds:
- `action_id`, `workflow_id`, `correlation_id`
- `user_id` and `google_account_email`
- `action_type` (`save_gmail_draft` or `create_calendar_event`)
- Canonicalized `parameters_json` validated with Pydantic `extra="forbid"`
- `parameters_sha256` (SHA-256 hex digest of canonical JSON)
- `version` and `parent_action_id`
- `created_at` and `expires_at`
- `approval_status` (`pending | approved | superseded | rejected | expired`)
- `idempotency_key` (unique DB constraint + `idempotency_records` row)
- `execution_status` (`not_started | executing | succeeded | failed | ambiguous_timeout`)

| Decision / Condition | Server Behavior |
|---|---|
| `APPROVE` | Authorizes only that exact `action_id`, `version`, and `parameters_sha256`. Never authorizes a sibling action. |
| `EDIT` | Marks the old proposal `superseded` and creates `version + 1` in `pending` state requiring fresh approval. |
| `REJECT` | Permanently sets `approval_status = "rejected"`; subsequent execution returns `409 Conflict`. |
| Expired proposal | Automatically transitions to `expired` and fails closed (`410 Gone`). |
| Parameter / hash mismatch | Rejected (`422 Unprocessable Entity`) and logged (`approval.hash_mismatch`). |
| Account switched since proposal | `claim_for_execution()` rejects (`409 Conflict`) and logs `approval.account_mismatch_blocked`. |
| Cross-user access | Denied (`403 Forbidden`) and logged (`approval.cross_user_blocked`). |
| Duplicate / concurrent execution | PostgreSQL `SELECT ... FOR UPDATE` + atomic `UPDATE ... WHERE execution_status = 'not_started'` + unique `idempotency_records` insert allows at most one claim (`409` for losers). |
| Ambiguous write timeout | Transitions to `ambiguous_timeout`; **never** auto-retries to avoid duplicate drafts or events. |

---

## 9. Security Architecture

- **Authentication & Sessions:** `scrypt` password hashes, pinned `HS256` JWTs (`src/aegisops/auth/security.py`), and server-side revocable `user_sessions` rows. Logout revokes immediately.
- **OAuth 2.0 + PKCE (`S256`):** Single-use expiring CSRF `state` bound to `user_id` (`oauth_states` table), encrypted `code_verifier`, fail-closed `validate_granted_scopes()` rejecting forbidden scopes (`mail.google.com`, `gmail.modify`, `gmail.send`, `spreadsheets`, `calendar`, `drive`).
- **Encryption at Rest:** Access tokens, refresh tokens, and PKCE verifiers encrypted with Fernet derived via HKDF-SHA256 from `TOKEN_ENCRYPTION_KEY` (`src/aegisops/storage/crypto.py`).
- **Production Fail-Fast Validation (`src/aegisops/config.py`):** In `staging`/`production`, startup aborts if secrets are `<32` chars, `DATABASE_URL` is SQLite, `WORKSPACE_MCP_MODE=mock`, `COOKIE_SECURE=false`, CORS contains `*`, or `GOOGLE_OAUTH_REDIRECT_URI` is non-HTTPS or loopback.
- **Access-Log & Audit Redaction:** `RedactAccessLogQueryFilter` (adapted from `google_workspace_mcp` `core/log_formatter.py`) scrubs OAuth callback query strings in `uvicorn.access` logs (`GET /workspace/oauth/callback?<query-redacted>`). `RedactingJsonFormatter` and `AuditLogger` recursively scrub tokens, JWTs, `Authorization:` headers, and email bodies.
- **Per-Request MCP Tool Narrowing:** `StreamableHTTPWorkspaceMCPClient` validates `X-MCP-Tools` locally via `_normalize_tools_header()` (failing closed on blank/missing/non-ASCII values) and sends it on every request to `workspace-mcp`'s `ToolsetHeaderMiddleware`.
- **Optional Signed Gateway Identity:** `src/aegisops/auth/gateway.py` implements `ES256` JWT assertions, JWKS export, and PostgreSQL-backed `gateway_jti_replays` replay protection (mutually exclusive with `EXTERNAL_OAUTH21_PROVIDER=true`).

> **Important Google OAuth scope disclosure:** The Gmail API has **no draft-only scope**. `https://www.googleapis.com/auth/gmail.compose` grants both draft management and email sending at Google's raw API layer, and `https://www.googleapis.com/auth/calendar.events` grants create/update/delete at Google's raw API layer. AegisOps blocks sending and event update/delete at the **application allowlist and MCP server boundary**—it does not claim Google's raw OAuth token itself is draft-only or create-only.

See [docs/SECURITY_AND_APPROVAL.md](docs/SECURITY_AND_APPROVAL.md) for full details.

---

## 10. Google Workspace Integration

- **Pinned MCP Server:** `ghcr.io/taylorwilsdon/google_workspace_mcp:2.10.2@sha256:e245aad8ef09e3408eec2e81e81ebbbfecb276edce4bfa49d473b7a6a382ca6f`
- **Mode:** Stateless External OAuth 2.1 Resource Server (`MCP_ENABLE_OAUTH21=true`, `EXTERNAL_OAUTH21_PROVIDER=true`, `WORKSPACE_MCP_STATELESS_MODE=true`).
- **Identity Mapping:** In OAuth 2.1 / gateway mode, upstream `workspace-mcp` strips `user_google_email` from registered tool schemas and derives identity from the verified `Bearer ya29.*` token. AegisOps checks `user_google_email == actor_google_email` locally before omitting `user_google_email` on the wire.
- **Drive Scope Elimination:** `list_spreadsheets` is disabled in both `BLOCKED_TOOLS` and `WORKSPACE_MCP_DISABLED_TOOLS`. Spreadsheets are accessed strictly by explicit ID or URL using `spreadsheets.readonly`.
- **Plain-Text v2.10.2 Output Parsing:** `src/aegisops/see/retriever.py` parses real upstream text outputs (`read_sheet_values`, `search_gmail_messages`, `get_gmail_messages_content_batch`, `get_events`, `query_freebusy`), and `src/aegisops/act/dispatcher.py` extracts `Draft ID:` and `Event ID:` / `calendar/event?eid=...`.
- **Token Validation Concurrency:** `WORKSPACE_MCP_TOKEN_VALIDATION_CACHE_TTL` defaults to `0` (instant revocation) paired with `WORKSPACE_MCP_TOKEN_VALIDATION_WORKERS=8` (eliminating 5-way and 8-way concurrent burst shedding observed at upstream's default `4`).

---

## 11. Technology Stack

| Layer | Technology |
|---|---|
| Backend API | FastAPI, Uvicorn, Pydantic v2, httpx |
| Agent Orchestration | LangGraph (`StateGraph`, `interrupt`/`Command`), `langchain-openai` (optional; deterministic fallback included) |
| Workspace Protocol | `fastmcp>=4.1.2` client → private stateless `google_workspace_mcp:2.10.2` sidecar over Streamable HTTP |
| Persistence & Migrations | PostgreSQL 16 (`psycopg` v3, `langgraph-checkpoint-postgres`), SQLAlchemy 2.0, Alembic (SQLite supported for dev/fast tests) |
| Security & Crypto | PyJWT, `cryptography` (Fernet + HKDF-SHA256), `scrypt`, PKCE (`S256`), ES256/JWKS |
| User Interface | Streamlit |
| Tooling & CI | Pytest, `pytest-asyncio`, Ruff (format + lint), Docker, Docker Compose, GitHub Actions (3 jobs), Render Blueprint |

---

## 12. Project Directory Structure

```text
.
├── .github/workflows/
│   └── ci.yml                       # 3 CI jobs: lint-and-test, postgres-verification, docker-build
├── alembic/
│   ├── env.py
│   └── versions/
│       ├── 0001_initial_schema.py   # Users, sessions, tokens, oauth_states, workflows, proposals, idempotency, audit
│       └── 0002_gateway_jti_table.py# Distributed ES256 gateway JTI replay protection
├── assets/
│   └── aegisops-banner.svg          # Custom README hero banner
├── deploy/
│   ├── LIVE_GOOGLE_TEST_SETUP.md    # Dedicated sandbox Google OAuth & opt-in live test guide
│   └── README.md                    # Docker Compose, Render Blueprint, migrations, rollback
├── docs/
│   ├── ARCHITECTURE.md
│   ├── EXPERIMENT_LOG.md            # Executed experiments, tests, and benchmarks (EXP-01..EXP-20)
│   ├── IMPLEMENTATION_PLAN.md
│   ├── SECURITY_AND_APPROVAL.md
│   ├── SOURCE_MAPPING.md            # File-by-file upstream provenance decisions
│   ├── SOURCE_REVIEW.md             # Factual review of both reference repositories
│   └── THIRD_PARTY_NOTICES.md       # MIT licenses & attribution for upstream references
├── src/aegisops/
│   ├── act/dispatcher.py            # Sole module permitted to invoke allow_writes=True MCP tools
│   ├── approval/                    # Strict param schemas, canonical hashing, ApprovalService state machine
│   ├── auth/                        # HS256 JWT sessions, PKCE Google OAuth, ES256/JWKS gateway
│   ├── connect/                     # Allowlist, StreamableHTTP/Mock MCP clients, ReadOnlyToolGuard
│   ├── experience/                  # FastAPI routers (api_routes.py) & Streamlit UI (streamlit_app.py)
│   ├── quality/                     # Policies, injection defense, log redaction, in-process metrics
│   ├── see/                         # Bounded parallel Sheets/Gmail/Calendar retrieval & v2.10.2 parsers
│   ├── sense/                       # Request validation, URL/range parsing, timezone normalization
│   ├── storage/                     # SQLAlchemy models, Fernet/HKDF crypto, AuditLogger, async checkpointer
│   ├── think/                       # LangGraph StateGraph, WorkflowPlanner, state schema
│   ├── config.py                    # Typed env settings with fail-fast production checks
│   └── main.py                      # FastAPI app factory & middleware
├── tests/
│   ├── eval/benchmark_workflow.py   # Offline p50/p95/p99 & contention benchmark
│   ├── integration/                 # OAuth/MCP, API auth/Streamlit smoke, E2E restart/resume tests
│   ├── live/                        # Opt-in live Google Workspace tests (-m live)
│   ├── postgres/                    # Real PostgreSQL 16 tests (-m postgres)
│   ├── security/                    # M10–M13C.2 hardening, approval isolation, redaction, toolset matrix
│   └── unit/                        # Core schemas, allowlist, crypto, planner, policy unit tests
├── .dockerignore
├── .env.example                     # Safe placeholder template (no secrets)
├── .gitignore
├── .python-version
├── alembic.ini
├── docker-compose.yml               # Local 4-service stack (postgres, private workspace-mcp, api, ui)
├── Dockerfile                       # Non-root python:3.12-slim production image
├── pyproject.toml                   # Package metadata (aegisops 0.1.0, Python >=3.12,<3.14)
├── render.yaml                      # Render Blueprint (pserv MCP + web API + web UI + Postgres)
└── README.md
```

---

## 13. Installation Requirements

- **Python:** `3.12` or `3.13` (`requires-python = ">=3.12,<3.14"`)
- **Package manager:** `uv` (recommended) or `pip`
- **Containers (full stack):** Docker Desktop / Docker Engine with Docker Compose v2
- **Database:** SQLite (built-in for local dev/fast tests) or PostgreSQL 16 (production & `-m postgres` suite)
- **Optional external credentials:** Google Cloud OAuth 2.0 Web Application client (for live Workspace access) and `OPENAI_API_KEY` (for LLM-backed planning; deterministic offline planner is used when unset)

---

## 14. Local Development Setup

```bash
git clone https://github.com/itsananytripathi/AegisOps.git
cd AegisOps

uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -e ".[dev,ui,postgres]"

cp .env.example .env
```

For fast local exploration **without** Google OAuth credentials, set `WORKSPACE_MCP_MODE=mock` in `.env` (strictly forbidden in `staging`/`production`).

```bash
# Terminal 1 — FastAPI backend
uvicorn aegisops.main:app --reload --host 127.0.0.1 --port 8000

# Terminal 2 — Streamlit UI
streamlit run src/aegisops/experience/streamlit_app.py --server.port 8501
```

---

## 15. Environment Variables

All secrets belong in local `.env` (gitignored) or your cloud platform's secret manager. Never commit real values.

| Variable | Required | Default / Example | Notes |
|---|---|---|---|
| `APP_ENV` | Yes | `development` | `development \| test \| staging \| production` |
| `APP_SECRET_KEY` | Prod | *(empty in dev)* | `>=32` chars (`openssl rand -hex 32`); used for HS256 JWT signing |
| `TOKEN_ENCRYPTION_KEY` | Prod | *(falls back to `APP_SECRET_KEY` in dev)* | `>=32` chars; HKDF-SHA256 master secret for Fernet token encryption |
| `COOKIE_SECURE` | Prod | `false` (dev) / `true` (Compose/prod) | Must be `true` in `staging`/`production` |
| `POSTGRES_PASSWORD` | Compose | *(required in Compose `.env`)* | PostgreSQL password for local Compose stack |
| `DATABASE_URL` | Yes | `sqlite:///./aegisops-dev.db` | Production must use `postgresql+psycopg://...` |
| `GOOGLE_CLIENT_ID` | Live Google | *(empty)* | Google OAuth 2.0 **Web application** client ID |
| `GOOGLE_CLIENT_SECRET` | Live Google | *(empty)* | Google OAuth 2.0 client secret |
| `GOOGLE_OAUTH_REDIRECT_URI` | Live Google | `http://127.0.0.1:8000/workspace/oauth/callback` | Must be HTTPS and non-loopback in `staging`/`production` |
| `WORKSPACE_MCP_MODE` | Yes | `http` | `http` or `mock` (`mock` forbidden in prod) |
| `WORKSPACE_MCP_URL` | Yes | `http://127.0.0.1:8001/mcp` | `http://workspace-mcp:8001/mcp` inside Compose |
| `WORKSPACE_MCP_TOKEN_VALIDATION_CACHE_TTL` | Optional | `0` | Seconds (`0` = instant revocation, max `300`) |
| `WORKSPACE_MCP_TOKEN_VALIDATION_WORKERS` | Optional | `8` | Concurrent Google `userinfo` validation workers |
| `OPENAI_API_KEY` | Optional | *(empty)* | Deterministic offline planner used when unset |
| `OPENAI_MODEL` | Optional | `gpt-4o-mini` | Planner model name |
| `ALLOWED_CORS_ORIGINS` | Optional | `http://localhost:8501,http://127.0.0.1:8501` | Wildcard `*` forbidden in prod |
| `AEGISOPS_API_BASE_URL` | UI | `http://127.0.0.1:8000` | Backend URL used by Streamlit |
| `GATEWAY_IDENTITY_ENABLED` | Optional | `false` | ES256/JWKS mode; mutually exclusive with OAuth 2.1 external provider |

---

## 16. Docker Compose Setup

```bash
cp .env.example .env
# Set APP_ENV=development, COOKIE_SECURE=false, POSTGRES_PASSWORD, APP_SECRET_KEY,
# TOKEN_ENCRYPTION_KEY, and (for live Google) GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET.

docker compose up --build -d
docker compose ps
curl -sf http://127.0.0.1:8000/health
curl -sf http://127.0.0.1:8000/ready
curl -sf http://127.0.0.1:8501/_stcore/health
```

Compose topology:
- `aegisops-api` (`127.0.0.1:8000->8000/tcp`) — runs `alembic upgrade head` then Uvicorn.
- `aegisops-ui` (`127.0.0.1:8501->8501/tcp`) — Streamlit frontend.
- `workspace-mcp` (`8000/tcp` internal only, **no published host port**) — pinned `google_workspace_mcp:2.10.2` sidecar on `internal` + `public` (outbound HTTPS to Google APIs only).
- `postgres` (`5432/tcp` internal only, **no published host port**) — persistent `postgres_data` volume.

---

## 17. Google OAuth Configuration

1. Create a Google Cloud project and enable: **Gmail API**, **Google Sheets API**, and **Google Calendar API**.
2. Configure the OAuth Consent Screen and add your dedicated test Gmail account under **Test users**.
3. Create an OAuth 2.0 Client ID of type **Web application** with exact authorized redirect URI:
   - Local dev: `http://127.0.0.1:8000/workspace/oauth/callback`
   - Production: `https://<your-api-domain>/workspace/oauth/callback`
4. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_OAUTH_REDIRECT_URI` in local `.env` (never commit them).
5. Requested least-privilege scopes (`GOOGLE_MVP_SCOPES`): `openid`, `email`, `profile`, `spreadsheets.readonly`, `gmail.readonly`, `gmail.compose`, `calendar.readonly`, `calendar.events`.

Full sandbox instructions: [deploy/LIVE_GOOGLE_TEST_SETUP.md](deploy/LIVE_GOOGLE_TEST_SETUP.md).

---

## 18. Testing and Verification

### Local checks

```bash
# Formatting & lint
ruff format --check src tests
ruff check src tests

# Fast unit, integration, and security suite (SQLite)
pytest -v -m "not postgres and not live"

# Real PostgreSQL 16 verification suite
AEGISOPS_TEST_POSTGRES_URL="postgresql+psycopg://postgres@127.0.0.1:5432/aegisops_test" \
  pytest tests/postgres -v -m postgres
```

### Latest verified test & CI results

| Suite / Job | Result | Evidence |
|---|---|---|
| GitHub Actions `lint-and-test` ([run `50853344744`](https://github.com/itsananytripathi/AegisOps/actions/runs/50853344744)) | **Passed** | `57 files already formatted`, `All checks passed!`, **`104 passed, 7 deselected`** (`11.51s`) |
| GitHub Actions `postgres-verification` ([run `50853344744`](https://github.com/itsananytripathi/AegisOps/actions/runs/50853344744)) | **Passed** | **`4 passed`** (`2.86s`) against `postgres:16-alpine` |
| GitHub Actions `docker-build` ([run `50853344744`](https://github.com/itsananytripathi/AegisOps/actions/runs/50853344744)) | **Passed** | Clean independent `docker build -t aegisops:ci .` (zero reference repos) |
| Live Google read-only verification (EXP-16) | **Passed** | Sheets `2` rows, Gmail `10` messages with bodies, Calendar `0` events / `0` busy, invalid sheet ID returned explicit `HttpError 404` |
| Live Google approved writes (EXP-20, M13C Phase 2) | **Passed** | 1 Gmail draft created (`r-4866503110091837471`, NOT sent); 1 Calendar event created & read back (`sfog4o70qqq4c41ltam6nperto`); duplicate/rejected/pending/blocked ops refused; `9` audit events persisted |

Opt-in live tests (`tests/live/test_google_workspace_live.py`) are marked `-m live` and skipped by default unless `AEGISOPS_LIVE_TESTS=1` (and `AEGISOPS_LIVE_ENABLE_WRITES=1` for write checks) are explicitly set.

---

## 19. API and UI Access (Local Demo)

> **Note:** `http://127.0.0.1:8501/` is a **local development URL** running via Docker Compose or Streamlit—it is **not** a publicly hosted demo. A public HTTPS URL will be added here only after cloud deployment is verified.

| Endpoint / Surface | Local URL | Auth |
|---|---|---|
| Streamlit UI | `http://127.0.0.1:8501/` | Login/register inside UI |
| FastAPI OpenAPI docs | `http://127.0.0.1:8000/docs` | Public schema; routes require auth |
| Health check | `http://127.0.0.1:8000/health` | Public (`{"status":"ok","service":"aegisops"}`) |
| Readiness check | `http://127.0.0.1:8000/ready` | Public (`503` if DB or MCP unavailable) |
| Auth routes | `/auth/register`, `/auth/login`, `/auth/logout`, `/auth/me` | Session cookie / Bearer JWT |
| Workspace OAuth | `/workspace/oauth/start`, `/workspace/oauth/callback`, `/workspace/status`, `/workspace/disconnect` | Auth + single-use CSRF `state` |
| Workflows | `POST /workflows`, `GET /workflows`, `GET /workflows/{id}` | Auth (owner-scoped) |
| Approvals | `GET /approvals/pending`, `GET /approvals/{id}`, `POST /approvals/{id}/decision`, `POST /approvals/{id}/execute` | Auth (owner-scoped + hash/account checks) |
| Audit & Metrics | `GET /audit`, `GET /metrics` | Auth |

---

## 20. Documentation Index

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — system layers, module responsibilities, MVP action policy.
- [docs/SECURITY_AND_APPROVAL.md](docs/SECURITY_AND_APPROVAL.md) — approval state machine, OAuth scope limits, `X-MCP-Tools`, token cache trade-offs, log redaction.
- [docs/SOURCE_REVIEW.md](docs/SOURCE_REVIEW.md) — factual audit of both upstream reference repositories.
- [docs/SOURCE_MAPPING.md](docs/SOURCE_MAPPING.md) — file-by-file provenance and adaptation decisions.
- [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md) — MIT copyright notices and dependency licenses.
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) — milestone status table.
- [docs/EXPERIMENT_LOG.md](docs/EXPERIMENT_LOG.md) — executed test runs and benchmarks (`EXP-01`–`EXP-20`).
- [deploy/README.md](deploy/README.md) — Docker Compose, Render Blueprint, migrations, rollback.
- [deploy/LIVE_GOOGLE_TEST_SETUP.md](deploy/LIVE_GOOGLE_TEST_SETUP.md) — sandbox Google OAuth and opt-in live tests.

---

## 21. Reference Repository Attribution

AegisOps was developed with reference to two MIT-licensed open-source repositories (both kept outside Git tracking and excluded from Docker builds):

- **`taylorwilsdon/google_workspace_mcp` (v2.10.2, MIT, Copyright © 2025 Taylor Wilsdon):** Invoked strictly as an isolated, private, pinned OCI sidecar over Streamable HTTP (`WORKSPACE_MCP_MODE=http`). The query-string redaction pattern from `core/log_formatter.py` (`RedactAccessLogQueryFilter`) is adapted in `src/aegisops/quality/policies.py`. Full notice in [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).
- **`MAQuesada/Google-Workspace-Agent` (v0.1.0, MIT, Copyright © 2025 Manuel Quesada):** Conceptual reference only (typed LangGraph orchestration and SSE progress concepts). Insecure auth, plaintext token storage, fail-open guardrails, blocking async checkpointer wrapper, missing OAuth CSRF state, and direct Google API workers were **explicitly rejected**.

---

## 22. Current Implementation Status

| Milestone | State | Summary |
|---|---|---|
| M1–M9 (Core architecture, auth, MCP, LangGraph, approval, UI, Docker/CI config) | **Complete** | Implemented and verified locally. |
| M10–M12.1 (Security hardening, single-store tokens, digest pinning, tool audit) | **Complete** | `ES256`/JWKS, distributed JTI replay store, `drive.readonly` eliminated, `manage_calendar` blocked, `manage_event` create-only. |
| M13C Phase 1 & 13C.2 (Live OAuth, read-only, log redaction, `X-MCP-Tools`, TTL benchmark) | **Complete** | Real Google reads verified; Uvicorn access-log query redaction & server-side `X-MCP-Tools` verified; `TTL=0`, `WORKERS=8`. |
| M13C Phase 2 (Authorized live Gmail draft + Calendar event) | **Complete** | 1 synthetic draft (`r-4866503110091837471`, unsent) + 1 event (`sfog4o70qqq4c41ltam6nperto`) + 9 audit events verified. |
| M13D (Git, GitHub, 3 GitHub Actions CI jobs) | **Complete** | Pushed to `origin/main`; CI run `50853344744` green across all 3 jobs. *(Note: repo visibility is currently `PUBLIC` — see Known Limitations.)* |
| M14 (Render/Railway cloud deployment) | **Pending** | `render.yaml` ready; **not yet deployed publicly**. |
| Reference cleanup | **Not started** | Retained locally until cloud deployment and verified backup are complete. |

---

## 23. Known Limitations

- **Google OAuth scope ceiling:** `gmail.compose` allows sending and `calendar.events` allows update/delete at Google's raw API layer; blocking is enforced at the AegisOps/MCP boundary.
- **Upstream blank `X-MCP-Tools` behavior:** On `workspace-mcp` v2.10.2 itself, an absent or blank header exposes all 16 operator-enabled tools. AegisOps mitigates this client-side by failing closed in `_normalize_tools_header()`.
- **No caching by default (`TTL=0`):** Keeps revocation instantaneous, at the cost of ~670–790 ms Google `userinfo` validation overhead per uncached MCP session. Raising `WORKSPACE_MCP_TOKEN_VALIDATION_WORKERS=8` eliminated 5-way/8-way burst shedding.
- **No public cloud deployment yet:** `render.yaml` is prepared and CI builds the Docker image, but no remote URL is live yet.
- **No root `LICENSE` file yet:** Upstream MIT licenses are preserved in `docs/THIRD_PARTY_NOTICES.md`, but AegisOps's own license has not yet been formally added.
- **GitHub visibility:** `itsananytripathi/AegisOps` is currently **public**; confirm whether you want it kept public or switched to private in GitHub Settings.
- **No real-time SSE streaming yet:** Workflow execution currently returns on completion/interrupt rather than streaming node-by-node progress.

---

## 24. Development Roadmap

- **Cloud deployment (M14):** Deploy `render.yaml` with private `workspace-mcp`, persistent PostgreSQL, HTTPS OAuth callback, and verify remote `/health` and `/ready`.
- **Formal license & release:** Add root `LICENSE`, tag `v0.1.0`, and optionally publish signed container images.
- **Observability & UX:** Opt-in OpenTelemetry tracing, authenticated SSE progress streaming, and typed client-side Google API error guidance.
- **Gmail thread context:** Read-only `get_gmail_thread_content` for richer reply drafts.
- **Future clients:** Reuse the authenticated FastAPI contract for desktop/mobile apps or messaging bots.

---

## 25. What I Would Improve Next

*Ideas below are future improvements, not currently implemented features:*

- **Structured error classification:** Parse upstream `HttpError` / quota / `accessNotConfigured` hints into typed API error codes instead of relying on loose string checks.
- **OpenTelemetry tracing:** Correlate spans across `aegisops-api` → `workspace-mcp` with PII-gated user attributes.
- **Authenticated SSE progress streaming:** Stream `Sense → See → Think` progress events in Streamlit and future clients.
- **Full-thread Gmail retrieval:** Add `get_gmail_thread_content` to `READ_ONLY_TOOLS` for multi-turn reply context.
- **Revocation-aware validation caching:** Pair a short cache TTL with an explicit invalidation hook on disconnect/logout.
- **Automated dependency & container scanning:** Add `pip-audit` and Trivy/SBOM checks in CI.

---

## 26. What Did Not Work and Lessons Learned

- **Private Docker network blocked Google egress (`401 invalid_token`):** Attaching `workspace-mcp` solely to `internal: true` blocked DNS/HTTPS to `www.googleapis.com`. Fixed by adding `public` for outbound egress while keeping zero published host ports.
- **OAuth 2.1 stripped `user_google_email` from tool schemas:** In stateless `EXTERNAL_OAUTH21_PROVIDER=true` mode, upstream v2.10.2 removes `user_google_email` and rejects it as an unexpected argument. Fixed by validating account identity locally before omitting it on the wire.
- **Upstream read tools return plain text, not JSON:** Live probing showed formatted strings for Sheets, Gmail, and Calendar (and `calendar/event?eid=...` without `Event ID:` on create). Added explicit v2.10.2 parsers in `retriever.py` and `dispatcher.py`.
- **`TTL=0` + 4 workers shed concurrent bursts:** Under 5-way and 8-way bursts, upstream's default 4-worker pool rejected requests (`capacity exhausted`). Benchmarking showed `WORKERS=8` eliminated shedding while keeping `TTL=0`.
- **Streamlit duplicate widget keys:** Rendering the same proposal across tabs raised `StreamlitDuplicateElementKey`. Fixed with deterministic context-scoped keys (`_proposal_widget_key`).
- **First GitHub Actions CI run failed collection in `postgres-verification`:** A test file imported `streamlit_app` at module top-level, but that job does not install `[ui]`. Moved the import inside the UI test function and scoped the job to `pytest tests/postgres -v -m postgres`.
- **Rejected upstream patterns:** `Google-Workspace-Agent`'s static JWT (`"sub": "DMS"`), client-supplied `username`, fail-open guardrails, plaintext SQLite token storage, missing OAuth CSRF `state`, and sync-in-async checkpointer were all deliberately excluded.

---

## 27. About the Creator

**Anany Tripathi** — AI & Machine Learning Engineer building reliable, human-in-the-loop agentic systems and production AI workflows.

- **GitHub:** [itsananytripathi](https://github.com/itsananytripathi)
- **LinkedIn:** [Anany Tripathi](https://www.linkedin.com/in/anany-tripathi-2947b1358/)
- **Project Repository:** [itsananytripathi/AegisOps](https://github.com/itsananytripathi/AegisOps)

## 28. Connect With Me

- **LinkedIn:** https://www.linkedin.com/in/anany-tripathi-2947b1358/
- **GitHub:** https://github.com/itsananytripathi
- **Email:** anany.tripathivns@gmail.com
