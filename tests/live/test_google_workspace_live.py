"""Opt-in live Google Workspace integration tests (dedicated test account only).

These tests are SKIPPED by default. They NEVER send emails and NEVER modify or
delete existing user data.

Read-only live run:
    AEGISOPS_LIVE_TESTS=1 \
    WORKSPACE_MCP_URL=http://127.0.0.1:8001/mcp \
    AEGISOPS_LIVE_ACCESS_TOKEN=<short-lived-ya29-token> \
    AEGISOPS_LIVE_GOOGLE_EMAIL=test-account@gmail.com \
    AEGISOPS_LIVE_SPREADSHEET_ID=<test-sheet-id> \
    AEGISOPS_LIVE_SHEET_RANGE="Sheet1!A1:F10" \
    pytest -m live -v

Optional approved write verification (draft + calendar event ONLY; NO send/delete):
    Add AEGISOPS_LIVE_ENABLE_WRITES=1
"""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegisops.act.dispatcher import ActionDispatcher
from aegisops.approval.models import ApprovalRequest
from aegisops.approval.service import ApprovalService
from aegisops.auth.security import create_user
from aegisops.connect.allowlist import ToolNotAllowedError
from aegisops.connect.workspace_mcp import (
    ReadOnlyToolGuard,
    StreamableHTTPWorkspaceMCPClient,
)
from aegisops.see.retriever import WorkspaceContextRetriever
from aegisops.sense.intake import normalize_request
from aegisops.sense.models import IdentityContext, UserRequest
from aegisops.storage.db import DatabaseManager, WorkflowRecord

LIVE_ENABLED = os.getenv("AEGISOPS_LIVE_TESTS") == "1"
LIVE_WRITES_ENABLED = os.getenv("AEGISOPS_LIVE_ENABLE_WRITES") == "1"

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not LIVE_ENABLED,
        reason="Opt-in live test; set AEGISOPS_LIVE_TESTS=1 with dedicated test Google account",
    ),
]


def _build_live_client() -> tuple[StreamableHTTPWorkspaceMCPClient, str]:
    mcp_url = os.environ["WORKSPACE_MCP_URL"]
    google_email = os.environ["AEGISOPS_LIVE_GOOGLE_EMAIL"]
    access_token = os.environ["AEGISOPS_LIVE_ACCESS_TOKEN"]

    async def _token_provider(_user_id: str) -> str:
        return access_token

    client = StreamableHTTPWorkspaceMCPClient(
        url=mcp_url,
        access_token_provider=_token_provider,
    )
    return client, google_email


@pytest.mark.asyncio
async def test_live_google_workspace_read_only_retrieval() -> None:
    client, google_email = _build_live_client()
    sheet_id = os.environ["AEGISOPS_LIVE_SPREADSHEET_ID"]
    sheet_range = os.getenv("AEGISOPS_LIVE_SHEET_RANGE", "Sheet1!A1:F10")
    gmail_query = os.getenv("AEGISOPS_LIVE_GMAIL_QUERY", "meeting")

    guard = ReadOnlyToolGuard(client)
    retriever = WorkspaceContextRetriever(guard)

    now = datetime.now(UTC)
    identity = IdentityContext(
        user_id="live-test-user",
        email=google_email,
        google_account_email=google_email,
        timezone="UTC",
    )
    req = UserRequest(
        request_text=(
            "Read pending meeting rows from my test Google Sheet, retrieve recent "
            "Gmail context, and check Calendar availability"
        ),
        conversation_id="live-smoke",
        spreadsheet_id=sheet_id,
        sheet_range=sheet_range,
        gmail_query=gmail_query,
        calendar_time_min=now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        calendar_time_max=(now + timedelta(days=3))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
    )
    intent = normalize_request(req, identity)
    ctx = await retriever.retrieve(intent, identity)
    assert not ctx.retrieval_errors, f"Live retrieval errors: {ctx.retrieval_errors}"
    assert isinstance(ctx.sheet_rows, list)
    assert isinstance(ctx.email_summaries, list)
    assert isinstance(ctx.calendar_items, list)


@pytest.mark.asyncio
async def test_live_blocked_tools_remain_rejected() -> None:
    client, google_email = _build_live_client()
    for tool, args in [
        ("send_gmail_message", {"user_google_email": google_email, "to": google_email}),
        ("modify_sheet_values", {"user_google_email": google_email, "spreadsheet_id": "x"}),
        ("list_spreadsheets", {"user_google_email": google_email}),
        ("manage_calendar", {"user_google_email": google_email, "action": "delete"}),
        ("manage_event", {"user_google_email": google_email, "action": "delete", "event_id": "x"}),
    ]:
        with pytest.raises(ToolNotAllowedError):
            await client.call_tool(
                tool,
                args,
                allow_writes=True,
                actor_user_id="live-test-user",
                actor_google_email=google_email,
            )


@pytest.mark.asyncio
@pytest.mark.skipif(
    not LIVE_WRITES_ENABLED,
    reason="Set AEGISOPS_LIVE_ENABLE_WRITES=1 to test approved draft & event creation",
)
async def test_live_approved_draft_and_calendar_event_creation() -> None:
    """Creates ONE Gmail draft (NOT sent) and ONE Calendar event after explicit approval."""
    client, google_email = _build_live_client()
    approvals = ApprovalService()
    dispatcher = ActionDispatcher(client, approvals)

    start_dt = (datetime.now(UTC) + timedelta(days=2)).replace(minute=0, second=0, microsecond=0)
    end_dt = start_dt + timedelta(minutes=30)

    with tempfile.TemporaryDirectory() as tmp:
        db_mgr = DatabaseManager(f"sqlite:///{Path(tmp) / 'live.db'}")
        db_mgr.create_schema()
        try:
            with db_mgr.session() as db:
                user = create_user(
                    db,
                    email="live-runner@example.com",
                    password="LiveRunnerPassword123!",
                    display_name="Live Runner",
                )
                wf_id = "wf_live_sandbox_1"
                db.add(
                    WorkflowRecord(
                        workflow_id=wf_id,
                        user_id=user.user_id,
                        conversation_id="live-writes",
                        correlation_id="corr-live-writes",
                        request_text="Live sandbox approved draft and event creation",
                        status="awaiting_approval",
                    )
                )
                db.commit()

                draft_p = approvals.create_proposal(
                    db,
                    workflow_id=wf_id,
                    user_id=user.user_id,
                    google_account_email=google_email,
                    action_type="save_gmail_draft",
                    parameters={
                        "to": google_email,
                        "subject": "[AegisOps Sandbox] Approved Draft Check",
                        "body": "Synthetic verification draft. Not sent automatically.",
                    },
                    correlation_id="corr-live-writes",
                )
                approvals.apply_decision(
                    db,
                    action_id=draft_p.action_id,
                    actor_user_id=user.user_id,
                    request=ApprovalRequest(decision="approve"),
                )
                draft_res = await dispatcher.execute_approved_action(
                    db,
                    action_id=draft_p.action_id,
                    actor_user_id=user.user_id,
                    actor_google_account_email=google_email,
                )
                assert draft_res.execution_status == "succeeded", draft_res.error_message

                event_p = approvals.create_proposal(
                    db,
                    workflow_id=wf_id,
                    user_id=user.user_id,
                    google_account_email=google_email,
                    action_type="create_calendar_event",
                    parameters={
                        "summary": "[AegisOps Sandbox] Approved Event Check",
                        "start_time": start_dt.isoformat().replace("+00:00", "Z"),
                        "end_time": end_dt.isoformat().replace("+00:00", "Z"),
                        "timezone": "UTC",
                        "description": "Synthetic verification event created after approval.",
                    },
                    correlation_id="corr-live-writes",
                )
                approvals.apply_decision(
                    db,
                    action_id=event_p.action_id,
                    actor_user_id=user.user_id,
                    request=ApprovalRequest(decision="approve"),
                )
                event_res = await dispatcher.execute_approved_action(
                    db,
                    action_id=event_p.action_id,
                    actor_user_id=user.user_id,
                    actor_google_account_email=google_email,
                )
                assert event_res.execution_status == "succeeded", event_res.error_message
        finally:
            db_mgr.dispose()
