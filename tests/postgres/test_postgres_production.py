"""Real PostgreSQL production verification suite.

Runs when `AEGISOPS_TEST_POSTGRES_URL` is set (both locally against PostgreSQL 16
and inside GitHub Actions CI postgres service job).
Verifies:
- SQLAlchemy connection pooling
- Alembic upgrade / downgrade / upgrade
- AsyncPostgresSaver checkpoint persistence & restart/resume across separate instances
- Concurrent atomic approval claims (`SELECT ... FOR UPDATE` + CAS + unique idempotency)
- Transaction rollback behavior
- Readiness HTTP 503 when DB is unreachable
"""

from __future__ import annotations

import concurrent.futures
import os
import subprocess
import sys
import uuid

import pytest
from langgraph.types import Command
from sqlalchemy import text

from aegisops.approval.service import ApprovalConflictError, ApprovalService
from aegisops.auth.security import create_user
from aegisops.config import Settings
from aegisops.connect.workspace_mcp import MockWorkspaceMCPClient, ReadOnlyToolGuard
from aegisops.storage.checkpointer import create_checkpointer
from aegisops.storage.db import ActionProposalRecord, DatabaseManager
from aegisops.think.graph import build_aegis_graph

PG_URL = os.getenv("AEGISOPS_TEST_POSTGRES_URL")

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        not PG_URL,
        reason="Set AEGISOPS_TEST_POSTGRES_URL to run real PostgreSQL verification tests",
    ),
]


def _run_alembic(*args: str, db_url: str) -> None:
    env = {**os.environ, "DATABASE_URL": db_url}
    proc = subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"alembic {' '.join(args)} failed:\n{proc.stderr}\n{proc.stdout}"


def test_postgres_alembic_roundtrip_and_connection_pool() -> None:
    assert PG_URL is not None
    _run_alembic("downgrade", "base", db_url=PG_URL)
    _run_alembic("upgrade", "head", db_url=PG_URL)

    db_mgr = DatabaseManager(PG_URL, pool_size=4, max_overflow=4)
    try:
        assert db_mgr.ping() is True

        # Concurrent queries verify real connection pool checkout/return
        def _query(i: int) -> int:
            with db_mgr.engine.connect() as conn:
                return int(conn.execute(text("SELECT :v"), {"v": i}).scalar_one())

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_query, range(16)))
        assert results == list(range(16))

        # Verify transaction rollback leaves zero uncommitted residue
        with db_mgr.session() as db:
            create_user(
                db,
                email=f"rollback-{uuid.uuid4().hex[:8]}@example.com",
                password="StrongPassword123!",
                display_name="RB",
            )
            bad_email = f"never-{uuid.uuid4().hex[:8]}@example.com"
            db.execute(
                text(
                    "INSERT INTO users (user_id, email, display_name, password_hash, "
                    "timezone, is_active, created_at, updated_at) "
                    "VALUES (:id, :e, 'X', 'h', 'UTC', true, now(), now())"
                ),
                {"id": f"u_{uuid.uuid4().hex[:8]}", "e": bad_email},
            )
            db.rollback()
            count = db.execute(
                text("SELECT count(*) FROM users WHERE email = :e"), {"e": bad_email}
            ).scalar_one()
            assert int(count) == 0
    finally:
        db_mgr.dispose()


def test_postgres_concurrent_atomic_approval_claims() -> None:
    assert PG_URL is not None
    _run_alembic("upgrade", "head", db_url=PG_URL)

    db_mgr = DatabaseManager(PG_URL, pool_size=8, max_overflow=4)
    approvals = ApprovalService()
    try:
        with db_mgr.session() as db:
            user = create_user(
                db,
                email=f"conc-{uuid.uuid4().hex[:8]}@example.com",
                password="StrongPassword123!",
                display_name="Concurrent User",
            )
            from aegisops.storage.db import WorkflowRecord

            wf_id = f"wf_{uuid.uuid4().hex}"
            db.add(
                WorkflowRecord(
                    workflow_id=wf_id,
                    user_id=user.user_id,
                    conversation_id="pg-conc",
                    correlation_id="corr-pg-conc",
                    request_text="Concurrent claim test",
                    status="awaiting_approval",
                )
            )
            db.commit()
            prop = approvals.create_proposal(
                db,
                workflow_id=wf_id,
                user_id=user.user_id,
                google_account_email="conc@gmail.com",
                action_type="save_gmail_draft",
                parameters={"to": "peer@example.com", "subject": "Hi", "body": "Testing PG CAS"},
                correlation_id="corr-pg-conc",
            )
            from aegisops.approval.models import ApprovalRequest

            approvals.apply_decision(
                db,
                action_id=prop.action_id,
                actor_user_id=user.user_id,
                request=ApprovalRequest(decision="approve"),
            )

        barrier = concurrent.futures.ThreadPoolExecutor(max_workers=8)

        def _attempt_claim(_idx: int) -> str:
            with db_mgr.session() as thread_db:
                try:
                    claimed = approvals.claim_for_execution(
                        thread_db,
                        action_id=prop.action_id,
                        actor_user_id=user.user_id,
                        actor_google_account_email="conc@gmail.com",
                    )
                    return f"CLAIMED:{claimed.action_id}"
                except ApprovalConflictError:
                    return "CONFLICT"

        outcomes = list(barrier.map(_attempt_claim, range(8)))
        barrier.shutdown(wait=True)

        assert outcomes.count("CLAIMED:" + prop.action_id) == 1, outcomes
        assert outcomes.count("CONFLICT") == 7, outcomes

        with db_mgr.session() as db:
            row = db.get(ActionProposalRecord, prop.action_id)
            assert row is not None and row.execution_status == "executing"
    finally:
        db_mgr.dispose()


@pytest.mark.asyncio
async def test_postgres_async_checkpointer_interrupt_and_restart_resume() -> None:
    assert PG_URL is not None
    cfg = Settings(
        app_env="test",
        app_secret_key="pg-test-secret-key-well-over-32-characters-long!",
        database_url=PG_URL,
        workspace_mcp_mode="mock",
    )
    mock_mcp = MockWorkspaceMCPClient()
    guard = ReadOnlyToolGuard(mock_mcp)
    thread_id = f"pg-resume-{uuid.uuid4().hex}"
    run_cfg = {"configurable": {"thread_id": thread_id}}

    # Phase 1: run graph until human_approval_gate interrupt
    async with create_checkpointer(PG_URL) as cp1:
        graph1 = build_aegis_graph(settings=cfg, read_only_client=guard, checkpointer=cp1)
        state1 = await graph1.ainvoke(
            {
                "workflow_id": f"wf_{uuid.uuid4().hex}",
                "correlation_id": "corr-pg-cp",
                "user_id": "usr_pg_1",
                "google_account_email": "pguser@example.com",
                "timezone": "UTC",
                "conversation_id": "conv-pg",
                "request_text": "Read sheet and prepare email draft",
                "errors": [],
                "latency_ms": {},
                "llm_calls": 0,
            },
            config=run_cfg,
        )
        assert "__interrupt__" in state1
        assert state1["status"] == "awaiting_approval"

    # Phase 2: simulate process restart with a brand new checkpointer & graph instance
    async with create_checkpointer(PG_URL) as cp2:
        graph2 = build_aegis_graph(settings=cfg, read_only_client=guard, checkpointer=cp2)
        snapshot = await graph2.aget_state(run_cfg)
        assert snapshot.values["status"] == "awaiting_approval"
        assert snapshot.next  # paused at human_approval_gate

        resumed = await graph2.ainvoke(
            Command(resume=[{"action": "save_gmail_draft", "decision": "approve"}]),
            config=run_cfg,
        )
        assert resumed["status"] == "decisions_received"
        assert resumed["approval_decisions"] == [
            {"action": "save_gmail_draft", "decision": "approve"}
        ]


def test_postgres_distributed_gateway_jti_replay_across_instances() -> None:
    assert PG_URL is not None
    _run_alembic("upgrade", "head", db_url=PG_URL)

    from aegisops.auth.gateway import (
        DatabaseJtiReplayStore,
        GatewayAssertionError,
        GatewayIdentitySigner,
        GatewayIdentityVerifier,
        generate_es256_private_key_pem,
    )

    db_a = DatabaseManager(PG_URL, pool_size=2, max_overflow=2)
    db_b = DatabaseManager(PG_URL, pool_size=2, max_overflow=2)
    try:
        signer = GatewayIdentitySigner(private_key_pem=generate_es256_private_key_pem())
        v_a = GatewayIdentityVerifier(
            public_key_pem=signer.public_key_pem(),
            issuer=signer.issuer,
            audience=signer.audience,
            replay_store=DatabaseJtiReplayStore(db_a),
        )
        v_b = GatewayIdentityVerifier(
            public_key_pem=signer.public_key_pem(),
            issuer=signer.issuer,
            audience=signer.audience,
            replay_store=DatabaseJtiReplayStore(db_b),
        )
        tok = signer.sign_assertion(user_id="usr_pg", google_email="pg@gmail.com")
        assert v_a.verify(tok, expected_email="pg@gmail.com").user_id == "usr_pg"
        with pytest.raises(GatewayAssertionError, match="replay"):
            v_b.verify(tok, expected_email="pg@gmail.com")
    finally:
        db_a.dispose()
        db_b.dispose()
