"""Milestone 13B: independent Gmail/Calendar approval isolation & OAuth redirect checks."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from aegisops.config import Settings
from aegisops.connect.allowlist import ToolNotAllowedError, validate_tool_call
from aegisops.connect.workspace_mcp import MockWorkspaceMCPClient
from tests.conftest import auth_headers, register_and_login


def _create_both_proposals(client: TestClient, headers: dict[str, str], conv_id: str) -> dict:
    resp = client.post(
        "/workflows",
        headers=headers,
        json={
            "request_text": (
                "Read pending meetings from Sheet, check Gmail context and Calendar "
                "availability, draft an email and propose a calendar event"
            ),
            "conversation_id": conv_id,
            "spreadsheet_id": "sheet-abc-123",
            "gmail_query": "Architecture",
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert len(data["proposals"]) == 2
    return data


def test_scenario_a_gmail_approved_calendar_rejected(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client, email="iso-a@example.com")
    headers = auth_headers(token)
    wf = _create_both_proposals(client, headers, "iso-a")

    draft_p = next(p for p in wf["proposals"] if p["action_type"] == "save_gmail_draft")
    event_p = next(p for p in wf["proposals"] if p["action_type"] == "create_calendar_event")

    # Approve ONLY Gmail draft
    apr = client.post(
        f"/approvals/{draft_p['action_id']}/decision",
        headers=headers,
        json={
            "decision": "approve",
            "expected_parameters_sha256": draft_p["parameters_sha256"],
            "execute_on_approve": False,
        },
    )
    assert apr.status_code == 200

    # Reject Calendar proposal
    rej = client.post(
        f"/approvals/{event_p['action_id']}/decision",
        headers=headers,
        json={"decision": "reject"},
    )
    assert rej.status_code == 200
    assert rej.json()["approval_status"] == "rejected"

    # Execute approved Gmail action -> exactly 1 draft created, NEVER sent
    ex_draft = client.post(
        f"/approvals/{draft_p['action_id']}/execute",
        headers=headers,
        params={"expected_parameters_sha256": draft_p["parameters_sha256"]},
    )
    assert ex_draft.status_code == 200
    assert ex_draft.json()["execution_status"] == "succeeded"
    assert len(mock_mcp.created_drafts) == 1
    assert mock_mcp.created_drafts[0]["action"] == "create"
    assert len(mock_mcp.created_events) == 0

    # Rejected Calendar cannot execute
    ex_event = client.post(f"/approvals/{event_p['action_id']}/execute", headers=headers)
    assert ex_event.status_code == 409
    assert len(mock_mcp.created_events) == 0

    # Gmail approval cannot be reused or re-executed to duplicate draft
    dup_draft = client.post(f"/approvals/{draft_p['action_id']}/execute", headers=headers)
    assert dup_draft.status_code == 409
    assert len(mock_mcp.created_drafts) == 1

    # Gmail approval hash cannot execute Calendar proposal
    cross_hash = client.post(
        f"/approvals/{event_p['action_id']}/execute",
        headers=headers,
        params={"expected_parameters_sha256": draft_p["parameters_sha256"]},
    )
    assert cross_hash.status_code == 409

    # Never sent email, never updated/deleted calendar
    assert all(name != "send_gmail_message" for name, _ in mock_mcp.call_history)
    assert all(name != "manage_calendar" for name, _ in mock_mcp.call_history)


def test_scenario_b_gmail_approved_calendar_left_pending(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client, email="iso-b@example.com")
    headers = auth_headers(token)
    wf = _create_both_proposals(client, headers, "iso-b")

    draft_p = next(p for p in wf["proposals"] if p["action_type"] == "save_gmail_draft")
    event_p = next(p for p in wf["proposals"] if p["action_type"] == "create_calendar_event")

    # Approve and execute ONLY Gmail draft; leave Calendar pending
    ex = client.post(
        f"/approvals/{draft_p['action_id']}/decision",
        headers=headers,
        json={
            "decision": "approve",
            "expected_parameters_sha256": draft_p["parameters_sha256"],
            "execute_on_approve": True,
        },
    )
    assert ex.status_code == 200
    assert ex.json()["execution_status"] == "succeeded"
    assert len(mock_mcp.created_drafts) == 1
    assert len(mock_mcp.created_events) == 0

    # Pending Calendar proposal MUST NOT execute
    pending_ex = client.post(f"/approvals/{event_p['action_id']}/execute", headers=headers)
    assert pending_ex.status_code == 409
    assert len(mock_mcp.created_events) == 0

    # Verify Calendar remains pending and send/update/delete remain blocked
    cal_state = client.get(f"/approvals/{event_p['action_id']}", headers=headers).json()
    assert cal_state["approval_status"] == "pending"
    assert all(name != "send_gmail_message" for name, _ in mock_mcp.call_history)
    with pytest.raises(ToolNotAllowedError):
        validate_tool_call("send_gmail_message", {}, allow_writes=True)
    with pytest.raises(ToolNotAllowedError):
        validate_tool_call("manage_event", {"action": "update"}, allow_writes=True)
    with pytest.raises(ToolNotAllowedError):
        validate_tool_call("manage_event", {"action": "delete"}, allow_writes=True)


def test_scenario_c_calendar_approved_gmail_unapproved(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client, email="iso-c@example.com")
    headers = auth_headers(token)
    wf = _create_both_proposals(client, headers, "iso-c")

    draft_p = next(p for p in wf["proposals"] if p["action_type"] == "save_gmail_draft")
    event_p = next(p for p in wf["proposals"] if p["action_type"] == "create_calendar_event")

    ex = client.post(
        f"/approvals/{event_p['action_id']}/decision",
        headers=headers,
        json={
            "decision": "approve",
            "expected_parameters_sha256": event_p["parameters_sha256"],
            "execute_on_approve": True,
        },
    )
    assert ex.status_code == 200
    assert len(mock_mcp.created_events) == 1
    assert len(mock_mcp.created_drafts) == 0

    # Pending Gmail proposal cannot execute
    assert (
        client.post(f"/approvals/{draft_p['action_id']}/execute", headers=headers).status_code
        == 409
    )
    assert len(mock_mcp.created_drafts) == 0


def test_production_rejects_localhost_or_http_oauth_redirect_uri() -> None:
    for env in ("staging", "production"):
        for bad_uri in (
            "http://127.0.0.1:8000/workspace/oauth/callback",
            "http://api.aegisops.example/workspace/oauth/callback",
            "https://localhost:8000/workspace/oauth/callback",
            "https://127.0.0.1:8000/workspace/oauth/callback",
            "https://0.0.0.0:8000/workspace/oauth/callback",
            "https://[::1]:8000/workspace/oauth/callback",
        ):
            with pytest.raises(RuntimeError, match="GOOGLE_OAUTH_REDIRECT_URI"):
                Settings(
                    app_env=env,
                    app_secret_key="x" * 40,
                    token_encryption_key="y" * 40,
                    database_url="postgresql+psycopg://u:p@db:5432/aegisops",
                    cookie_secure=True,
                    google_oauth_redirect_uri=bad_uri,
                ).validate_for_startup()

        # Valid staging/production HTTPS non-loopback redirect passes
        Settings(
            app_env=env,
            app_secret_key="x" * 40,
            token_encryption_key="y" * 40,
            database_url="postgresql+psycopg://u:p@db:5432/aegisops",
            cookie_secure=True,
            google_oauth_redirect_uri="https://api.aegisops.example/workspace/oauth/callback",
        ).validate_for_startup()

    # Local development allows HTTP loopback callback
    Settings(
        app_env="development",
        cookie_secure=False,
        google_oauth_redirect_uri="http://127.0.0.1:8000/workspace/oauth/callback",
    ).validate_for_startup()
