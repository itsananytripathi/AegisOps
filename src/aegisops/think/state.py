"""Typed workflow state for a resumable LangGraph run."""

from __future__ import annotations

from typing import Any, TypedDict


class AegisState(TypedDict, total=False):
    workflow_id: str
    correlation_id: str
    user_id: str
    google_account_email: str
    timezone: str
    conversation_id: str
    request_text: str
    raw_request: dict[str, Any]
    intent: dict[str, Any]
    context: dict[str, Any]
    plan: dict[str, Any]
    proposed_actions: list[dict[str, Any]]
    approval_decisions: list[dict[str, Any]]
    execution_results: list[dict[str, Any]]
    status: str
    final_response: str
    errors: list[str]
    latency_ms: dict[str, float]
    llm_calls: int
