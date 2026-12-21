"""Improved benchmark measuring p50/p95/p99, throughput, errors, and concurrent contention.

Explicitly labels mode (`offline_mock` vs `real_mcp`) so mock numbers are never
compared against live production workloads.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import statistics
import tempfile
import time
from pathlib import Path

from aegisops.approval.models import ApprovalRequest
from aegisops.approval.service import ApprovalConflictError, ApprovalService
from aegisops.auth.security import create_user
from aegisops.config import Settings
from aegisops.connect.workspace_mcp import MockWorkspaceMCPClient
from aegisops.sense.models import IdentityContext, UserRequest
from aegisops.storage.db import DatabaseManager, WorkflowRecord
from aegisops.think.graph import WorkflowOrchestrator


def _percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(p * (len(ordered) - 1)))))
    return ordered[idx]


def _print_stats(label: str, samples_ms: list[float], total_s: float, errors: int) -> None:
    throughput = len(samples_ms) / total_s if total_s > 0 else 0.0
    print(f"=== {label} ===")
    print(f"  samples={len(samples_ms)} errors={errors} throughput={throughput:.1f} req/s")
    if samples_ms:
        print(
            f"  p50={_percentile(samples_ms, 0.50):.2f}ms "
            f"p95={_percentile(samples_ms, 0.95):.2f}ms "
            f"p99={_percentile(samples_ms, 0.99):.2f}ms "
            f"mean={statistics.mean(samples_ms):.2f}ms "
            f"max={max(samples_ms):.2f}ms"
        )


async def run_benchmark(iterations: int = 30, concurrency: int = 4) -> None:
    pg_url = os.getenv("AEGISOPS_TEST_POSTGRES_URL")
    with tempfile.TemporaryDirectory() as tmp:
        db_url = pg_url or f"sqlite:///{Path(tmp) / 'bench.db'}"
        backend = "postgresql" if pg_url else "sqlite"
        print(f"Mode: offline_mock | Backend: {backend} | LLM: deterministic (no API call)")

        cfg = Settings(
            app_env="test",
            app_secret_key="benchmark-secret-key-minimum-32-characters-long!",
            database_url=db_url,
            workspace_mcp_mode="mock",
            openai_api_key=None,
        )
        db_mgr = DatabaseManager(cfg.database_url, pool_size=8, max_overflow=4)
        if not pg_url:
            db_mgr.create_schema()

        mcp = MockWorkspaceMCPClient()
        approvals = ApprovalService()
        orchestrator = WorkflowOrchestrator(
            settings=cfg, mcp_client=mcp, approval_service=approvals
        )

        with db_mgr.session() as db:
            user = create_user(
                db,
                email=f"bench-{int(time.time() * 1000)}@example.com",
                password="BenchPassword123!",
                display_name="Bench",
            )
            identity = IdentityContext(
                user_id=user.user_id,
                email=user.email,
                google_account_email=user.email,
                timezone="UTC",
            )

        # 1. Sequential end-to-end offline workflow latency
        seq_lat: list[float] = []
        seq_err = 0
        t0 = time.perf_counter()
        with db_mgr.session() as db:
            for i in range(iterations):
                req = UserRequest(
                    request_text=(
                        "Read pending meeting rows from Sheet, check Gmail context and "
                        "Calendar availability, prepare email draft and calendar event"
                    ),
                    conversation_id=f"bench-seq-{i}",
                    spreadsheet_id="sheet-bench-1",
                )
                s = time.perf_counter()
                try:
                    await orchestrator.start_workflow(db, request=req, identity=identity)
                except Exception:
                    seq_err += 1
                seq_lat.append((time.perf_counter() - s) * 1000.0)
        _print_stats(
            "Sequential Workflow (offline_mock)", seq_lat, time.perf_counter() - t0, seq_err
        )

        # 2. Concurrent approval claim contention benchmark
        with db_mgr.session() as db:
            wf_id = f"wf_bench_{int(time.time() * 1000)}"
            db.add(
                WorkflowRecord(
                    workflow_id=wf_id,
                    user_id=identity.user_id,
                    conversation_id="bench-contend",
                    correlation_id="corr-bench",
                    request_text="Contention test",
                    status="awaiting_approval",
                )
            )
            db.commit()
            prop = approvals.create_proposal(
                db,
                workflow_id=wf_id,
                user_id=identity.user_id,
                google_account_email=identity.google_account_email,
                action_type="save_gmail_draft",
                parameters={"to": "x@example.com", "subject": "T", "body": "B"},
                correlation_id="corr-bench",
            )
            approvals.apply_decision(
                db,
                action_id=prop.action_id,
                actor_user_id=identity.user_id,
                request=ApprovalRequest(decision="approve"),
            )

        def _claim(_idx: int) -> tuple[float, str]:
            s = time.perf_counter()
            with db_mgr.session() as tdb:
                try:
                    approvals.claim_for_execution(
                        tdb,
                        action_id=prop.action_id,
                        actor_user_id=identity.user_id,
                        actor_google_account_email=identity.google_account_email,
                    )
                    return (time.perf_counter() - s) * 1000.0, "CLAIMED"
                except ApprovalConflictError:
                    return (time.perf_counter() - s) * 1000.0, "CONFLICT"

        tc0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            claim_results = list(pool.map(_claim, range(concurrency * 2)))
        claim_lat = [r[0] for r in claim_results]
        claimed_cnt = sum(1 for r in claim_results if r[1] == "CLAIMED")
        conflict_cnt = sum(1 for r in claim_results if r[1] == "CONFLICT")
        _print_stats(
            f"Concurrent Claim Contention (claimed={claimed_cnt}, rejected={conflict_cnt})",
            claim_lat,
            time.perf_counter() - tc0,
            errors=0,
        )

        db_mgr.dispose()


if __name__ == "__main__":
    asyncio.run(run_benchmark())
