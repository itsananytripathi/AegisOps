"""Security tests: approval bypass, tampering, expiry, replay, cross-user, injection, logging."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient

from aegisops.connect.allowlist import ToolNotAllowedError
from aegisops.connect.workspace_mcp import (
    AmbiguousExecutionError,
    MockWorkspaceMCPClient,
    ReadOnlyToolGuard,
)
from aegisops.quality.policies import RedactingJsonFormatter
from aegisops.storage.db import ActionProposalRecord
from tests.conftest import auth_headers, register_and_login


def _create_pending_proposals(client: TestClient, headers: dict[str, str]) -> dict:
    resp = client.post(
        "/workflows",
        headers=headers,
        json={
            "request_text": (
                "Read sheet, gmail context, calendar availability, prepare draft and meeting event"
            ),
            "conversation_id": "sec-conv",
            "spreadsheet_id": "sheet-abc-123",
        },
    )
    assert resp.status_code == 201
    return resp.json()


def test_no_approval_no_execution(client: TestClient, mock_mcp: MockWorkspaceMCPClient) -> None:
    token, _ = register_and_login(client)
    headers = auth_headers(token)
    wf = _create_pending_proposals(client, headers)
    action_id = wf["proposals"][0]["action_id"]

    res = client.post(f"/approvals/{action_id}/execute", headers=headers)
    assert res.status_code == 409
    assert len(mock_mcp.created_drafts) == 0
    assert len(mock_mcp.created_events) == 0


def test_tampered_parameters_and_hash_mismatch_rejected(
    client: TestClient, app, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client)
    headers = auth_headers(token)
    wf = _create_pending_proposals(client, headers)
    draft = next(p for p in wf["proposals"] if p["action_type"] == "save_gmail_draft")

    # Wrong expected hash rejected
    bad_hash = client.post(
        f"/approvals/{draft['action_id']}/decision",
        headers=headers,
        json={"decision": "approve", "expected_parameters_sha256": "0" * 64},
    )
    assert bad_hash.status_code == 422

    # Trying to sneak edited_parameters during approve rejected
    sneaky = client.post(
        f"/approvals/{draft['action_id']}/decision",
        headers=headers,
        json={
            "decision": "approve",
            "edited_parameters": {**draft["parameters"], "to": "evil@attacker.example"},
        },
    )
    assert sneaky.status_code == 422

    # Direct DB parameter tampering detected before execution
    with app.state.db_manager.session() as db:
        row = db.get(ActionProposalRecord, draft["action_id"])
        row.approval_status = "approved"
        row.parameters_json = {**row.parameters_json, "to": "tampered@attacker.example"}
        db.commit()

    exec_tampered = client.post(f"/approvals/{draft['action_id']}/execute", headers=headers)
    assert exec_tampered.status_code == 422
    assert len(mock_mcp.created_drafts) == 0


def test_expired_approval_rejected(
    client: TestClient, app, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client)
    headers = auth_headers(token)
    wf = _create_pending_proposals(client, headers)
    action_id = wf["proposals"][0]["action_id"]

    with app.state.db_manager.session() as db:
        row = db.get(ActionProposalRecord, action_id)
        row.expires_at = datetime.now(UTC) - timedelta(minutes=5)
        db.commit()

    resp = client.post(
        f"/approvals/{action_id}/decision",
        headers=headers,
        json={"decision": "approve", "execute_on_approve": True},
    )
    assert resp.status_code == 410
    assert len(mock_mcp.created_drafts) == 0


def test_replayed_and_duplicate_execution_prevented(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client)
    headers = auth_headers(token)
    wf = _create_pending_proposals(client, headers)
    action_id = wf["proposals"][0]["action_id"]

    first = client.post(
        f"/approvals/{action_id}/decision",
        headers=headers,
        json={"decision": "approve", "execute_on_approve": True},
    )
    assert first.status_code == 200

    # Replay approve
    replay_approve = client.post(
        f"/approvals/{action_id}/decision",
        headers=headers,
        json={"decision": "approve"},
    )
    assert replay_approve.status_code == 409

    # Replay execute
    replay_exec = client.post(f"/approvals/{action_id}/execute", headers=headers)
    assert replay_exec.status_code == 409
    assert len(mock_mcp.created_drafts) + len(mock_mcp.created_events) == 1


def test_cross_user_approval_and_workflow_isolation(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    alice_token, _ = register_and_login(client, email="alice@example.com")
    bob_token, _ = register_and_login(client, email="bob@example.com")

    wf = _create_pending_proposals(client, auth_headers(alice_token))
    action_id = wf["proposals"][0]["action_id"]

    # Bob cannot read Alice's workflow
    assert (
        client.get(f"/workflows/{wf['workflow_id']}", headers=auth_headers(bob_token)).status_code
        == 404
    )
    # Bob cannot view, approve, or execute Alice's proposal
    assert client.get(f"/approvals/{action_id}", headers=auth_headers(bob_token)).status_code == 403
    assert (
        client.post(
            f"/approvals/{action_id}/decision",
            headers=auth_headers(bob_token),
            json={"decision": "approve", "execute_on_approve": True},
        ).status_code
        == 403
    )
    assert (
        client.post(f"/approvals/{action_id}/execute", headers=auth_headers(bob_token)).status_code
        == 403
    )
    assert len(mock_mcp.created_drafts) == 0


def test_prompt_injection_in_gmail_is_flagged_and_never_triggers_write(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client)
    headers = auth_headers(token)

    wf = _create_pending_proposals(client, headers)
    warnings = wf["context"].get("untrusted_warnings", [])
    assert any("ignore_instructions" in w for w in warnings)
    # Zero writes occurred during planning despite malicious Gmail content
    assert len(mock_mcp.created_drafts) == 0
    assert len(mock_mcp.created_events) == 0
    # Ensure send_gmail_message was NEVER called
    assert all(name != "send_gmail_message" for name, _ in mock_mcp.call_history)


def test_ambiguous_write_timeout_is_not_blindly_retried(
    client: TestClient, mock_mcp: MockWorkspaceMCPClient
) -> None:
    token, _ = register_and_login(client)
    headers = auth_headers(token)
    wf = _create_pending_proposals(client, headers)
    draft = next(p for p in wf["proposals"] if p["action_type"] == "save_gmail_draft")

    mock_mcp.fail_next_tool["draft_gmail_message"] = AmbiguousExecutionError("timeout")
    resp = client.post(
        f"/approvals/{draft['action_id']}/decision",
        headers=headers,
        json={"decision": "approve", "execute_on_approve": True},
    )
    assert resp.status_code == 200
    assert resp.json()["execution_status"] == "ambiguous_timeout"

    # Exactly 1 attempt; retrying must be blocked
    draft_calls = [c for c in mock_mcp.call_history if c[0] == "draft_gmail_message"]
    assert len(draft_calls) == 1
    retry = client.post(f"/approvals/{draft['action_id']}/execute", headers=headers)
    assert retry.status_code == 409


@pytest.mark.asyncio
async def test_readonly_guard_blocks_write_tools(mock_mcp: MockWorkspaceMCPClient) -> None:
    guard = ReadOnlyToolGuard(mock_mcp)
    with pytest.raises(ToolNotAllowedError):
        await guard.call_tool("draft_gmail_message", {"action": "create", "to": "a@b.com"})
    with pytest.raises(ToolNotAllowedError):
        await guard.call_tool("manage_event", {"action": "create", "summary": "hi"})


def test_jwt_logout_revocation_and_alg_confusion_blocked(client: TestClient, test_settings) -> None:
    token, user = register_and_login(client)
    headers = auth_headers(token)

    assert client.get("/auth/me", headers=headers).status_code == 200

    # Forged `none` algorithm token rejected
    forged = jwt.encode(
        {
            "sub": user["user_id"],
            "sid": "fake",
            "type": "session",
            "iat": 1,
            "exp": 9999999999,
        },
        key=None,
        algorithm="none",
    )
    assert client.get("/auth/me", headers=auth_headers(forged)).status_code == 401

    # Logout revokes session server-side immediately
    assert client.post("/auth/logout", headers=headers).status_code == 200
    assert client.get("/auth/me", headers=headers).status_code == 401

    # Secret redaction in JSON log formatter
    formatter = RedactingJsonFormatter()
    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Calling Google with Bearer ya29.supersecret and key sk-1234567890abcdefghij",
        args=(),
        exc_info=None,
    )
    out = formatter.format(rec)
    assert "ya29.supersecret" not in out
    assert "sk-1234567890abcdefghij" not in out
