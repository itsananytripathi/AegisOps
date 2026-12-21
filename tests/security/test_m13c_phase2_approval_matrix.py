"""Milestone 13C Phase 2 automated matrix: toolset fail-closed, list_tools auth, approvals."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from aegisops.approval.models import (
    ApprovalRequest,
    validate_and_normalize_parameters,
)
from aegisops.approval.service import ApprovalConflictError, ApprovalExpiredError, ApprovalService
from aegisops.auth.security import create_user
from aegisops.connect.allowlist import READ_ONLY_TOOLS, ToolNotAllowedError, validate_tool_call
from aegisops.connect.workspace_mcp import (
    MockWorkspaceMCPClient,
    ReadOnlyToolGuard,
    StreamableHTTPWorkspaceMCPClient,
    WorkspaceMCPError,
    _normalize_tools_header,
)
from aegisops.see.retriever import WorkspaceContextRetriever
from aegisops.sense.models import IdentityContext, NormalizedIntent
from aegisops.storage.db import ActionProposalRecord, DatabaseManager, WorkflowRecord
from tests.conftest import auth_headers, register_and_login


def _create_pair(client: TestClient, headers: dict[str, str], conv_id: str) -> tuple[dict, dict]:
    resp = client.post(
        "/workflows",
        headers=headers,
        json={
            "request_text": (
                "Read pending meetings from Sheet, check Gmail context and Calendar "
                "availability, draft an email and propose a calendar event"
            ),
            "conversation_id": conv_id,
            "spreadsheet_id": "sheet-phase2",
            "gmail_query": "Review",
        },
    )
    assert resp.status_code == 201, resp.text
    proposals = resp.json()["proposals"]
    draft_p = next(p for p in proposals if p["action_type"] == "save_gmail_draft")
    event_p = next(p for p in proposals if p["action_type"] == "create_calendar_event")
    return draft_p, event_p


def test_normalize_tools_header_fails_closed() -> None:
    for bad in (None, "", "   ", ",,", " , , "):
        with pytest.raises(ToolNotAllowedError):
            _normalize_tools_header(bad)
    for bad_name in ("search_gmail_me\u00dfages", "read_sheet_values;drop", "bad tool"):
        with pytest.raises(ToolNotAllowedError):
            _normalize_tools_header(bad_name)
    assert _normalize_tools_header("b_tool, a_tool, b_tool") == "a_tool,b_tool"


@pytest.mark.asyncio
async def test_list_tools_requires_actor_in_delegated_mode_and_retriever_never_calls_it(
    monkeypatch,
) -> None:
    async def _fake_token_provider(_uid: str) -> str:
        return "ya29.synthetic"

    client = StreamableHTTPWorkspaceMCPClient(
        url="http://127.0.0.1:8001/mcp",
        access_token_provider=_fake_token_provider,
    )
    guard = ReadOnlyToolGuard(client)

    # Without actor context: fails closed locally (never sends unauthenticated HTTP call)
    with pytest.raises(WorkspaceMCPError, match="actor_user_id"):
        await guard.list_tools()

    # With actor context: sends auth + read-only X-MCP-Tools and filters response
    captured_headers: dict[str, str] = {}

    class _Tool:
        def __init__(self, name: str) -> None:
            self.name = name

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def list_tools(self):
            return [_Tool("read_sheet_values"), _Tool("draft_gmail_message")]

    orig_headers = client._headers

    async def _capturing_builder(**kwargs):
        captured_headers.update(await orig_headers(**kwargs))
        return _FakeClient()

    monkeypatch.setattr(client, "_build_fastmcp_client", _capturing_builder)
    listed = await guard.list_tools(actor_user_id="u1", actor_google_email="a@example.com")
    assert listed == ["read_sheet_values"]
    assert captured_headers["Authorization"] == "Bearer ya29.synthetic"
    assert set(captured_headers["X-MCP-Tools"].split(",")) == set(READ_ONLY_TOOLS)

    # health_check() must NOT fall back to unauthenticated list_tools() in delegated mode
    import httpx

    async def _fail_get(self, _url):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(httpx.AsyncClient, "get", _fail_get)
    assert await client.health_check() is False

    # Production WorkspaceContextRetriever never calls list_tools()
    class _NoListToolsMCP(MockWorkspaceMCPClient):
        async def list_tools(self, *, actor_user_id=None, actor_google_email=None):
            raise AssertionError("Production retriever must not call list_tools()")

    retriever = WorkspaceContextRetriever(ReadOnlyToolGuard(_NoListToolsMCP()))
    intent = NormalizedIntent(
        request_text="Read sheet, gmail, calendar",
        needs_sheets=True,
        needs_gmail=True,
        needs_calendar=True,
        spreadsheet_id="sheet-1",
        calendar_time_min="2026-12-22T00:00:00Z",
        calendar_time_max="2026-12-29T00:00:00Z",
    )
    ctx = await retriever.retrieve(
        intent,
        IdentityContext(user_id="u1", email="a@example.com", google_account_email="a@example.com"),
    )
    assert not ctx.retrieval_errors


@pytest.mark.parametrize(
    "field,new_val",
    [
        ("to", "other@example.com"),
        ("subject", "Changed Subject"),
        ("body", "Changed Body"),
    ],
)
def test_gmail_draft_edit_invalidates_previous_approval(
    client: TestClient,
    mock_mcp: MockWorkspaceMCPClient,
    field: str,
    new_val: str,
) -> None:
    token, _ = register_and_login(client, email=f"gedit-{field}@example.com")
    headers = auth_headers(token)
    draft_p, _ = _create_pair(client, headers, f"gedit-{field}")

    # Approve v1 first
    assert (
        client.post(
            f"/approvals/{draft_p['action_id']}/decision",
            headers=headers,
            json={
                "decision": "approve",
                "expected_parameters_sha256": draft_p["parameters_sha256"],
                "execute_on_approve": False,
            },
        ).status_code
        == 200
    )

    edited = dict(draft_p["parameters"])
    edited[field] = new_val
    edit_resp = client.post(
        f"/approvals/{draft_p['action_id']}/decision",
        headers=headers,
        json={"decision": "edit", "edited_parameters": edited},
    )
    assert edit_resp.status_code == 200
    v2 = edit_resp.json()
    assert v2["version"] == 2
    assert v2["approval_status"] == "pending"
    assert v2["parameters_sha256"] != draft_p["parameters_sha256"]

    # v1 is superseded and CANNOT execute; v2 is pending and CANNOT execute
    assert (
        client.post(f"/approvals/{draft_p['action_id']}/execute", headers=headers).status_code
        == 409
    )
    assert client.post(f"/approvals/{v2['action_id']}/execute", headers=headers).status_code == 409
    assert len(mock_mcp.created_drafts) == 0


@pytest.mark.parametrize(
    "field,new_val",
    [
        ("summary", "Rescheduled Sync"),
        ("start_time", "2026-12-23T14:00:00Z"),
        ("end_time", "2026-12-23T15:00:00Z"),
    ],
)
def test_calendar_event_edit_invalidates_previous_approval(
    client: TestClient,
    mock_mcp: MockWorkspaceMCPClient,
    field: str,
    new_val: str,
) -> None:
    token, _ = register_and_login(client, email=f"cedit-{field}@example.com")
    headers = auth_headers(token)
    _, event_p = _create_pair(client, headers, f"cedit-{field}")

    assert (
        client.post(
            f"/approvals/{event_p['action_id']}/decision",
            headers=headers,
            json={"decision": "approve", "execute_on_approve": False},
        ).status_code
        == 200
    )

    edited = dict(event_p["parameters"])
    edited[field] = new_val
    if field == "start_time":
        edited["end_time"] = "2026-12-23T15:00:00Z"
    elif field == "end_time":
        edited["start_time"] = "2026-12-23T14:00:00Z"

    v2 = client.post(
        f"/approvals/{event_p['action_id']}/decision",
        headers=headers,
        json={"decision": "edit", "edited_parameters": edited},
    ).json()
    assert v2["version"] == 2 and v2["approval_status"] == "pending"
    assert (
        client.post(f"/approvals/{event_p['action_id']}/execute", headers=headers).status_code
        == 409
    )
    assert client.post(f"/approvals/{v2['action_id']}/execute", headers=headers).status_code == 409
    assert len(mock_mcp.created_events) == 0


def test_calendar_invalid_timezone_and_mutation_actions_rejected() -> None:
    for bad_params in (
        {
            "summary": "Bad TZ",
            "start_time": "2026-12-22T10:00:00Z",
            "end_time": "2026-12-22T10:30:00Z",
            "timezone": "Mars/Olympus_Mons",
        },
        {
            "summary": "Naive Timestamp",
            "start_time": "2026-12-22T10:00:00",
            "end_time": "2026-12-22T10:30:00",
            "timezone": "UTC",
        },
        {
            "summary": "Reversed Interval",
            "start_time": "2026-12-22T11:00:00Z",
            "end_time": "2026-12-22T10:00:00Z",
            "timezone": "UTC",
        },
    ):
        with pytest.raises(ValueError):
            validate_and_normalize_parameters("create_calendar_event", bad_params)

    for forbidden_action in ("update", "delete", "move", "rsvp"):
        with pytest.raises(ToolNotAllowedError):
            validate_tool_call("manage_event", {"action": forbidden_action}, allow_writes=True)


def test_failed_google_writes_never_report_success_and_mixed_matrix_isolated(
    client: TestClient,
    mock_mcp: MockWorkspaceMCPClient,
) -> None:
    token, _ = register_and_login(client, email="matrix-err@example.com")
    headers = auth_headers(token)

    # 1. Both pending -> neither executes
    d1, e1 = _create_pair(client, headers, "both-pending")
    assert client.post(f"/approvals/{d1['action_id']}/execute", headers=headers).status_code == 409
    assert client.post(f"/approvals/{e1['action_id']}/execute", headers=headers).status_code == 409

    # 2. Both rejected -> neither executes
    d2, e2 = _create_pair(client, headers, "both-rejected")
    for p in (d2, e2):
        assert (
            client.post(
                f"/approvals/{p['action_id']}/decision",
                headers=headers,
                json={"decision": "reject"},
            ).status_code
            == 200
        )
        assert (
            client.post(f"/approvals/{p['action_id']}/execute", headers=headers).status_code == 409
        )

    # 3. Google API failure on Gmail draft & Calendar event -> status=='failed', NOT succeeded
    mock_mcp.fail_next_tool["draft_gmail_message"] = WorkspaceMCPError("HTTP 503 backendError")
    res_d = client.post(
        f"/approvals/{d1['action_id']}/decision",
        headers=headers,
        json={"decision": "approve", "execute_on_approve": True},
    )
    assert res_d.status_code == 200
    assert res_d.json()["execution_status"] == "failed"
    assert res_d.json()["external_resource_id"] is None
    assert "503" in (res_d.json()["error_message"] or "")

    mock_mcp.fail_next_tool["manage_event"] = WorkspaceMCPError("HTTP 403 quotaExceeded")
    res_e = client.post(
        f"/approvals/{e1['action_id']}/decision",
        headers=headers,
        json={"decision": "approve", "execute_on_approve": True},
    )
    assert res_e.status_code == 200
    assert res_e.json()["execution_status"] == "failed"
    assert res_e.json()["external_resource_id"] is None
    assert "quotaExceeded" in (res_e.json()["error_message"] or "")

    # Failed execution cannot be blindly re-executed into a duplicate
    assert client.post(f"/approvals/{d1['action_id']}/execute", headers=headers).status_code == 409
    assert client.post(f"/approvals/{e1['action_id']}/execute", headers=headers).status_code == 409
    assert len(mock_mcp.created_drafts) == 0
    assert len(mock_mcp.created_events) == 0


def test_mixed_one_approved_and_one_expired_in_isolation(tmp_path) -> None:
    db_mgr = DatabaseManager(f"sqlite:///{tmp_path / 'exp.db'}")
    db_mgr.create_schema()
    approvals = ApprovalService()
    try:
        with db_mgr.session() as db:
            user = create_user(
                db,
                email="mixed-exp@example.com",
                password="StrongPassword123!",
                display_name="Exp",
            )
            db.add(
                WorkflowRecord(
                    workflow_id="wf_exp_1",
                    user_id=user.user_id,
                    conversation_id="conv-exp",
                    correlation_id="corr-exp",
                    request_text="Mixed expiry test",
                    status="awaiting_approval",
                )
            )
            db.commit()
            draft_p = approvals.create_proposal(
                db,
                workflow_id="wf_exp_1",
                user_id=user.user_id,
                google_account_email="mixed-exp@example.com",
                action_type="save_gmail_draft",
                parameters={"to": "a@example.com", "subject": "S", "body": "B"},
                correlation_id="corr-exp",
            )
            event_p = approvals.create_proposal(
                db,
                workflow_id="wf_exp_1",
                user_id=user.user_id,
                google_account_email="mixed-exp@example.com",
                action_type="create_calendar_event",
                parameters={
                    "summary": "E",
                    "start_time": "2026-12-22T10:00:00Z",
                    "end_time": "2026-12-22T10:30:00Z",
                    "timezone": "UTC",
                },
                correlation_id="corr-exp",
            )
            # Approve Gmail draft; force Calendar proposal expiry
            approvals.apply_decision(
                db,
                action_id=draft_p.action_id,
                actor_user_id=user.user_id,
                request=ApprovalRequest(decision="approve"),
            )
            row = db.get(ActionProposalRecord, event_p.action_id)
            assert row is not None
            row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
            db.commit()

            # Expired Calendar fails closed; approved Gmail claim still succeeds cleanly
            with pytest.raises(ApprovalExpiredError):
                approvals.claim_for_execution(
                    db, action_id=event_p.action_id, actor_user_id=user.user_id
                )
            claimed = approvals.claim_for_execution(
                db, action_id=draft_p.action_id, actor_user_id=user.user_id
            )
            assert claimed.action_id == draft_p.action_id
            with pytest.raises(ApprovalConflictError):
                approvals.claim_for_execution(
                    db, action_id=draft_p.action_id, actor_user_id=user.user_id
                )
    finally:
        db_mgr.dispose()
