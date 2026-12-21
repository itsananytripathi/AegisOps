"""Integration tests covering the full end-to-end workflow and restart/resume persistence."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from aegisops.connect.workspace_mcp import MockWorkspaceMCPClient
from aegisops.main import create_app
from tests.conftest import auth_headers, make_test_settings, register_and_login


def test_end_to_end_workflow_individual_approval_edit_reject_and_audit(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _user = register_and_login(client)
    headers = auth_headers(token)

    # Readiness check
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["database"] == "ok"

    # Submit full realistic request
    wf_resp = client.post(
        "/workflows",
        headers=headers,
        json={
            "request_text": (
                "Read the pending meeting information from my Google Sheet, find the "
                "relevant Gmail context, check my Calendar availability, prepare "
                "appropriate email drafts, and propose suitable meeting events."
            ),
            "conversation_id": "conv-e2e",
            "spreadsheet_id": "sheet-abc-123",
            "gmail_query": "Architecture",
        },
    )
    assert wf_resp.status_code == 201, wf_resp.text
    wf = wf_resp.json()
    assert wf["status"] == "awaiting_approval"
    assert len(wf["proposals"]) == 2
    assert len(mock_mcp.created_drafts) == 0
    assert len(mock_mcp.created_events) == 0

    draft_prop = next(p for p in wf["proposals"] if p["action_type"] == "save_gmail_draft")
    event_prop = next(p for p in wf["proposals"] if p["action_type"] == "create_calendar_event")

    # Approve and execute ONLY the Gmail draft
    dec_draft = client.post(
        f"/approvals/{draft_prop['action_id']}/decision",
        headers=headers,
        json={
            "decision": "approve",
            "expected_parameters_sha256": draft_prop["parameters_sha256"],
            "execute_on_approve": True,
        },
    )
    assert dec_draft.status_code == 200, dec_draft.text
    assert dec_draft.json()["execution_status"] == "succeeded"
    assert dec_draft.json()["external_resource_id"].startswith("draft_")
    assert len(mock_mcp.created_drafts) == 1
    # Gmail approval must NEVER execute the Calendar event
    assert len(mock_mcp.created_events) == 0

    # Edit the Calendar event -> supersedes v1 and creates v2 requiring fresh approval
    edited_params = dict(event_prop["parameters"])
    edited_params["summary"] = "Q1 Architecture Sync (Rescheduled)"
    edit_resp = client.post(
        f"/approvals/{event_prop['action_id']}/decision",
        headers=headers,
        json={
            "decision": "edit",
            "edited_parameters": edited_params,
            "expected_parameters_sha256": event_prop["parameters_sha256"],
        },
    )
    assert edit_resp.status_code == 200, edit_resp.text
    v2 = edit_resp.json()
    assert v2["version"] == 2
    assert v2["parent_action_id"] == event_prop["action_id"]
    assert v2["approval_status"] == "pending"
    assert v2["parameters_sha256"] != event_prop["parameters_sha256"]

    # Reject v2 -> permanently prevented from executing
    reject_resp = client.post(
        f"/approvals/{v2['action_id']}/decision",
        headers=headers,
        json={"decision": "reject"},
    )
    assert reject_resp.status_code == 200
    assert reject_resp.json()["approval_status"] == "rejected"

    exec_rejected = client.post(f"/approvals/{v2['action_id']}/execute", headers=headers)
    assert exec_rejected.status_code == 409
    assert len(mock_mcp.created_events) == 0

    # Verify audit trail recorded full lifecycle with redacted bodies
    audit_resp = client.get("/audit", headers=headers, params={"workflow_id": wf["workflow_id"]})
    assert audit_resp.status_code == 200
    event_types = {e["event_type"] for e in audit_resp.json()}
    assert "workflow.started" in event_types
    assert "workflow.planned" in event_types
    assert "proposal.created" in event_types
    assert "approval.approved" in event_types
    assert "action.execution.succeeded" in event_types
    assert "approval.edited_superseded" in event_types
    assert "approval.rejected" in event_types


def test_workflow_persists_across_app_restart(tmp_path: Path) -> None:
    db_file = tmp_path / "restart.db"
    settings1 = make_test_settings(db_file)
    mcp1 = MockWorkspaceMCPClient()
    app1 = create_app(settings1, mcp_client=mcp1)
    client1 = TestClient(app1)

    token, _ = register_and_login(client1, email="bob@example.com")
    headers = auth_headers(token)
    wf_resp = client1.post(
        "/workflows",
        headers=headers,
        json={
            "request_text": "Prepare email draft and meeting event",
            "conversation_id": "c-restart",
        },
    )
    assert wf_resp.status_code == 201
    wf_id = wf_resp.json()["workflow_id"]
    action_id = wf_resp.json()["proposals"][0]["action_id"]

    # Simulate process restart with a brand new app instance pointing at the same DB file
    settings2 = make_test_settings(db_file)
    mcp2 = MockWorkspaceMCPClient()
    app2 = create_app(settings2, mcp_client=mcp2)
    client2 = TestClient(app2)

    wf_after = client2.get(f"/workflows/{wf_id}", headers=headers)
    assert wf_after.status_code == 200
    assert wf_after.json()["status"] == "awaiting_approval"

    approve_after = client2.post(
        f"/approvals/{action_id}/decision",
        headers=headers,
        json={"decision": "approve", "execute_on_approve": True},
    )
    assert approve_after.status_code == 200
    assert approve_after.json()["execution_status"] == "succeeded"
    assert len(mcp2.created_drafts) + len(mcp2.created_events) == 1
