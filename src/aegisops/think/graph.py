"""LangGraph assembly point for AegisOps.

Pipeline:
    sense -> see -> think_plan -> prepare_proposals -> human_approval_gate (interrupt) -> finalize

Security boundary:
- Planning nodes ONLY receive `ReadOnlyToolGuard` (never write-capable tools).
- `human_approval_gate` pauses execution via LangGraph `interrupt(...)` until explicit
  per-action human decisions are recorded through `ApprovalService`.
- Actual execution happens strictly in `ActionDispatcher`.
"""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from sqlalchemy.orm import Session

from aegisops.approval.models import validate_and_normalize_parameters
from aegisops.approval.service import ApprovalService
from aegisops.config import Settings
from aegisops.connect.workspace_mcp import ReadOnlyToolGuard, WorkspaceToolClient
from aegisops.quality.metrics import metrics
from aegisops.quality.policies import correlation_id_var, validate_planned_action_policy
from aegisops.see.context import WorkspaceContext
from aegisops.see.retriever import WorkspaceContextRetriever
from aegisops.sense.intake import normalize_request
from aegisops.sense.models import IdentityContext, NormalizedIntent, UserRequest
from aegisops.storage.audit import AuditLogger, audit_logger
from aegisops.storage.db import WorkflowRecord
from aegisops.think.planner import WorkflowPlanner
from aegisops.think.state import AegisState

logger = logging.getLogger(__name__)


def build_aegis_graph(
    *,
    settings: Settings,
    read_only_client: ReadOnlyToolGuard,
    checkpointer: Any = None,
) -> Any:
    """Compile the AegisOps LangGraph workflow with zero write tools exposed to nodes."""
    retriever = WorkspaceContextRetriever(
        read_only_client,
        max_sheet_rows=settings.max_sheet_rows,
        max_gmail_messages=settings.max_gmail_messages,
        max_calendar_events=settings.max_calendar_events,
    )
    planner = WorkflowPlanner(settings)

    async def sense_node(state: AegisState) -> dict[str, Any]:
        started = time.perf_counter()
        raw = state.get("raw_request") or {
            "request_text": state["request_text"],
            "conversation_id": state["conversation_id"],
        }
        req = UserRequest.model_validate(raw)
        identity = IdentityContext(
            user_id=state["user_id"],
            email=state["google_account_email"],
            google_account_email=state["google_account_email"],
            timezone=state.get("timezone", "UTC"),
        )
        intent = normalize_request(req, identity)
        lat = dict(state.get("latency_ms") or {})
        lat["sense"] = round((time.perf_counter() - started) * 1000.0, 2)
        return {
            "intent": intent.model_dump(mode="json"),
            "latency_ms": lat,
            "status": "sensing_complete",
        }

    async def see_node(state: AegisState) -> dict[str, Any]:
        started = time.perf_counter()
        intent = NormalizedIntent.model_validate(state["intent"])
        identity = IdentityContext(
            user_id=state["user_id"],
            email=state["google_account_email"],
            google_account_email=state["google_account_email"],
            timezone=state.get("timezone", "UTC"),
        )
        ctx = await retriever.retrieve(intent, identity)
        lat = dict(state.get("latency_ms") or {})
        lat["see"] = round((time.perf_counter() - started) * 1000.0, 2)
        errors = list(state.get("errors") or [])
        errors.extend(ctx.retrieval_errors)
        return {
            "context": ctx.model_dump(mode="json"),
            "errors": errors,
            "latency_ms": lat,
            "status": "context_retrieved",
        }

    async def think_node(state: AegisState) -> dict[str, Any]:
        started = time.perf_counter()
        intent = NormalizedIntent.model_validate(state["intent"])
        ctx = WorkspaceContext.model_validate(state.get("context") or {})
        identity = IdentityContext(
            user_id=state["user_id"],
            email=state["google_account_email"],
            google_account_email=state["google_account_email"],
            timezone=state.get("timezone", "UTC"),
        )
        plan, llm_calls = await planner.generate_plan(intent, ctx, identity)
        lat = dict(state.get("latency_ms") or {})
        lat["think"] = round((time.perf_counter() - started) * 1000.0, 2)

        valid_proposals: list[dict[str, Any]] = []
        errors = list(state.get("errors") or [])
        flagged_senders: list[str] = []
        if ctx.untrusted_warnings:
            flagged_ids = {
                w.split(":", 1)[0].removeprefix("gmail_")
                for w in ctx.untrusted_warnings
                if w.startswith("gmail_")
            }
            for mail in ctx.email_summaries:
                if str(mail.get("id", "")) in flagged_ids and mail.get("from"):
                    flagged_senders.append(str(mail["from"]))

        for idx, action in enumerate(plan.planned_actions[: settings.max_proposals_per_workflow]):
            try:
                normalized_params = validate_and_normalize_parameters(
                    action.action_type, action.parameters
                )
                policy_params, policy_warnings = validate_planned_action_policy(
                    action_type=action.action_type,
                    parameters=normalized_params,
                    user_request_text=intent.request_text,
                    untrusted_emails_flagged=flagged_senders,
                )
                valid_proposals.append(
                    {
                        "action_type": action.action_type,
                        "rationale": action.rationale,
                        "parameters": policy_params,
                        "security_warnings": policy_warnings,
                    }
                )
            except Exception as exc:
                errors.append(f"blocked_proposal_{idx}: {exc}")

        if len(plan.planned_actions) > settings.max_proposals_per_workflow:
            errors.append(
                f"plan_truncated: capped at {settings.max_proposals_per_workflow} proposals"
            )

        return {
            "plan": plan.model_dump(mode="json"),
            "proposed_actions": valid_proposals,
            "errors": errors,
            "llm_calls": int(state.get("llm_calls") or 0) + llm_calls,
            "latency_ms": lat,
            "status": "awaiting_approval" if valid_proposals else "completed",
            "final_response": plan.summary,
        }

    def human_approval_gate_node(state: AegisState) -> dict[str, Any]:
        proposals = state.get("proposed_actions") or []
        if not proposals:
            return {"status": "completed"}

        # Durable LangGraph interrupt: pauses execution until human decisions resume it.
        resume_payload = interrupt(
            {
                "workflow_id": state.get("workflow_id"),
                "message": "Explicit per-action human approval is required before execution.",
                "proposed_actions": proposals,
            }
        )
        return {
            "approval_decisions": list(resume_payload)
            if isinstance(resume_payload, list)
            else [resume_payload],
            "status": "decisions_received",
        }

    def route_after_think(state: AegisState) -> str:
        return "human_approval_gate" if (state.get("proposed_actions") or []) else "finalize"

    def finalize_node(state: AegisState) -> dict[str, Any]:
        return {
            "status": state.get("status") or "completed",
            "final_response": state.get("final_response") or "Workflow finalized.",
        }

    builder = StateGraph(AegisState)
    builder.add_node("sense", sense_node)
    builder.add_node("see", see_node)
    builder.add_node("think", think_node)
    builder.add_node("human_approval_gate", human_approval_gate_node)
    builder.add_node("finalize", finalize_node)

    builder.add_edge(START, "sense")
    builder.add_edge("sense", "see")
    builder.add_edge("see", "think")
    builder.add_conditional_edges(
        "think",
        route_after_think,
        {"human_approval_gate": "human_approval_gate", "finalize": "finalize"},
    )
    builder.add_edge("human_approval_gate", "finalize")
    builder.add_edge("finalize", END)

    return builder.compile(checkpointer=checkpointer)


class WorkflowOrchestrator:
    """Coordinates LangGraph execution, durable workflow records, and proposal persistence."""

    def __init__(
        self,
        *,
        settings: Settings,
        mcp_client: WorkspaceToolClient,
        approval_service: ApprovalService,
        audit: AuditLogger | None = None,
        checkpointer: Any = None,
    ) -> None:
        self._settings = settings
        # Structurally isolate the planner behind ReadOnlyToolGuard!
        self._read_only_client = ReadOnlyToolGuard(mcp_client)
        self._approvals = approval_service
        self._audit = audit or audit_logger
        self._graph = build_aegis_graph(
            settings=settings,
            read_only_client=self._read_only_client,
            checkpointer=checkpointer,
        )

    async def start_workflow(
        self,
        db: Session,
        *,
        request: UserRequest,
        identity: IdentityContext,
        correlation_id: str | None = None,
    ) -> tuple[WorkflowRecord, list[dict[str, Any]]]:
        """Run Sense -> See -> Think -> Interrupt, persist workflow + pending proposals."""
        workflow_id = f"wf_{uuid.uuid4().hex}"
        corr = correlation_id or correlation_id_var.get() or uuid.uuid4().hex
        thread_config = {"configurable": {"thread_id": f"{identity.user_id}::{workflow_id}"}}

        wf = WorkflowRecord(
            workflow_id=workflow_id,
            user_id=identity.user_id,
            conversation_id=request.conversation_id,
            correlation_id=corr,
            request_text=request.request_text,
            status="running",
        )
        db.add(wf)
        db.commit()

        self._audit.record(
            db,
            event_type="workflow.started",
            status="running",
            actor_user_id=identity.user_id,
            workflow_id=workflow_id,
            correlation_id=corr,
            details={"conversation_id": request.conversation_id},
            commit=True,
        )

        initial_state: AegisState = {
            "workflow_id": workflow_id,
            "correlation_id": corr,
            "user_id": identity.user_id,
            "google_account_email": identity.google_account_email,
            "timezone": identity.timezone,
            "conversation_id": request.conversation_id,
            "request_text": request.request_text,
            "raw_request": request.model_dump(mode="json"),
            "errors": [],
            "latency_ms": {},
            "llm_calls": 0,
        }

        with metrics.timer("workflow.plan.ms"):
            result_state = await self._graph.ainvoke(initial_state, config=thread_config)

        # Persist every generated proposal through ApprovalService (status=pending).
        saved_proposals: list[dict[str, Any]] = []
        for raw_prop in result_state.get("proposed_actions") or []:
            proposal = self._approvals.create_proposal(
                db,
                workflow_id=workflow_id,
                user_id=identity.user_id,
                google_account_email=identity.google_account_email,
                action_type=raw_prop["action_type"],
                parameters=raw_prop["parameters"],
                correlation_id=corr,
                commit=False,
            )
            saved_proposals.append(proposal.model_dump(mode="json"))

        wf.intent_json = result_state.get("intent") or {}
        wf.context_json = result_state.get("context") or {}
        wf.plan_json = result_state.get("plan") or {}
        wf.final_response = result_state.get("final_response") or ""
        wf.errors_json = result_state.get("errors") or []
        wf.latency_ms = result_state.get("latency_ms") or {}
        wf.llm_calls = int(result_state.get("llm_calls") or 0)
        wf.status = "awaiting_approval" if saved_proposals else "completed"
        db.commit()
        db.refresh(wf)

        self._audit.record(
            db,
            event_type="workflow.planned",
            status=wf.status,
            actor_user_id=identity.user_id,
            workflow_id=workflow_id,
            correlation_id=corr,
            details={
                "proposal_count": len(saved_proposals),
                "llm_calls": wf.llm_calls,
                "latency_ms": wf.latency_ms,
                "errors": wf.errors_json,
            },
            commit=True,
        )
        metrics.inc(f"workflow.{wf.status}")
        return wf, saved_proposals

    def refresh_workflow_status(self, db: Session, *, workflow_id: str, user_id: str) -> str:
        """Recompute workflow status from its current proposal states."""
        wf = db.get(WorkflowRecord, workflow_id)
        if wf is None or wf.user_id != user_id:
            return "unknown"
        proposals = self._approvals.list_for_workflow(
            db, workflow_id=workflow_id, actor_user_id=user_id
        )
        active = [p for p in proposals if p.approval_status != "superseded"]
        if not active:
            new_status = "completed"
        elif any(p.approval_status == "pending" for p in active):
            new_status = "awaiting_approval"
        elif all(p.approval_status == "rejected" for p in active):
            new_status = "rejected"
        elif all(
            p.execution_status == "succeeded" for p in active if p.approval_status == "approved"
        ):
            any_executed = any(p.execution_status == "succeeded" for p in active)
            any_rejected_or_failed = any(
                p.approval_status in {"rejected", "expired"} or p.execution_status != "succeeded"
                for p in active
            )
            if any_executed and any_rejected_or_failed:
                new_status = "partially_completed"
            elif any_executed:
                new_status = "completed"
            else:
                new_status = "failed"
        elif any(p.execution_status in {"failed", "ambiguous_timeout"} for p in active):
            new_status = (
                "partially_completed"
                if any(p.execution_status == "succeeded" for p in active)
                else "failed"
            )
        else:
            new_status = "awaiting_execution"

        wf.status = new_status
        db.commit()
        return new_status
