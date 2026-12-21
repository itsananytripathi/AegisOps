"""Milestone 12.1 tests: Calendar/Gmail/Sheets allowlists & synthetic E2E approval paths."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from aegisops.connect.allowlist import (
    APPROVAL_REQUIRED_WRITE_TOOLS,
    BLOCKED_TOOLS,
    READ_ONLY_TOOLS,
    ToolNotAllowedError,
    validate_tool_call,
)
from aegisops.connect.workspace_mcp import MockWorkspaceMCPClient
from tests.conftest import auth_headers, register_and_login


def test_exact_allowlist_and_drive_elimination() -> None:
    assert "list_spreadsheets" not in READ_ONLY_TOOLS
    assert "list_spreadsheets" in BLOCKED_TOOLS
    assert "manage_calendar" in BLOCKED_TOOLS
    assert "send_gmail_message" in BLOCKED_TOOLS
    assert "modify_sheet_values" in BLOCKED_TOOLS
    assert APPROVAL_REQUIRED_WRITE_TOOLS == frozenset({"draft_gmail_message", "manage_event"})


def test_mutation_only_arguments_rejected_even_with_create_action() -> None:
    with pytest.raises(ToolNotAllowedError, match="forbidden argument"):
        validate_tool_call(
            "manage_event",
            {"action": "create", "event_id": "existing-evt-1", "summary": "Hack"},
            allow_writes=True,
        )
    with pytest.raises(ToolNotAllowedError, match="forbidden argument"):
        validate_tool_call(
            "manage_event",
            {"action": "create", "response": "declined"},
            allow_writes=True,
        )
    with pytest.raises(ToolNotAllowedError, match="forbidden argument"):
        validate_tool_call(
            "draft_gmail_message",
            {"action": "create", "draft_id": "existing-draft-1"},
            allow_writes=True,
        )
    with pytest.raises(ToolNotAllowedError, match="forbidden argument"):
        validate_tool_call(
            "draft_gmail_message",
            {"action": "create", "clear_fields": ["to"]},
            allow_writes=True,
        )


def test_synthetic_e2e_approve_calendar_event_draft_never_sent(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client, email="m121@example.com")
    headers = auth_headers(token)

    wf_resp = client.post(
        "/workflows",
        headers=headers,
        json={
            "request_text": (
                "Read pending meetings from Sheet, find Gmail context, check Calendar "
                "availability, draft an email and propose a calendar event"
            ),
            "conversation_id": "conv-m121",
            "spreadsheet_id": "sheet-abc-123",
            "gmail_query": "Architecture",
        },
    )
    assert wf_resp.status_code == 201
    wf = wf_resp.json()
    assert wf["status"] == "awaiting_approval"

    # Confirm read calls happened and ZERO writes happened before approval
    called_tools = [name for name, _ in mock_mcp.call_history]
    assert "read_sheet_values" in called_tools
    assert "search_gmail_messages" in called_tools
    assert "query_freebusy" in called_tools
    assert "list_spreadsheets" not in called_tools
    assert "draft_gmail_message" not in called_tools
    assert "manage_event" not in called_tools
    assert "send_gmail_message" not in called_tools

    draft_p = next(p for p in wf["proposals"] if p["action_type"] == "save_gmail_draft")
    event_p = next(p for p in wf["proposals"] if p["action_type"] == "create_calendar_event")

    # Approve and execute the Calendar event specifically
    res_event = client.post(
        f"/approvals/{event_p['action_id']}/decision",
        headers=headers,
        json={
            "decision": "approve",
            "expected_parameters_sha256": event_p["parameters_sha256"],
            "execute_on_approve": True,
        },
    )
    assert res_event.status_code == 200
    assert res_event.json()["execution_status"] == "succeeded"
    assert len(mock_mcp.created_events) == 1
    assert mock_mcp.created_events[0]["action"] == "create"
    # Gmail draft must NOT have been created or sent by Calendar approval
    assert len(mock_mcp.created_drafts) == 0

    # Approve and execute Gmail draft -> saved as DRAFT (never sent!)
    res_draft = client.post(
        f"/approvals/{draft_p['action_id']}/decision",
        headers=headers,
        json={
            "decision": "approve",
            "expected_parameters_sha256": draft_p["parameters_sha256"],
            "execute_on_approve": True,
        },
    )
    assert res_draft.status_code == 200
    assert res_draft.json()["execution_status"] == "succeeded"
    assert len(mock_mcp.created_drafts) == 1
    assert mock_mcp.created_drafts[0]["action"] == "create"
    assert all(name != "send_gmail_message" for name, _ in mock_mcp.call_history)
    assert all(name != "manage_calendar" for name, _ in mock_mcp.call_history)

    # Confirm final workflow status and audit trail
    final_wf = client.get(f"/workflows/{wf['workflow_id']}", headers=headers).json()
    assert final_wf["status"] == "completed"
    audit_events = client.get(
        "/audit", headers=headers, params={"workflow_id": wf["workflow_id"]}
    ).json()
    types = {e["event_type"] for e in audit_events}
    assert "action.execution.succeeded" in types
    assert len([e for e in audit_events if e["event_type"] == "action.execution.succeeded"]) == 2
