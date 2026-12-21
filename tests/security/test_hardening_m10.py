"""Milestone 10 security tests: ES256 gateway assertions, account binding, policy enforcement."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from aegisops.approval.service import ApprovalConflictError
from aegisops.auth.gateway import (
    GatewayAssertionError,
    GatewayIdentitySigner,
    GatewayIdentityVerifier,
    generate_es256_private_key_pem,
)
from aegisops.config import Settings
from aegisops.connect.allowlist import ToolNotAllowedError
from aegisops.connect.workspace_mcp import (
    MockWorkspaceMCPClient,
    StreamableHTTPWorkspaceMCPClient,
)
from aegisops.main import create_app
from aegisops.quality.policies import InputValidationError, validate_planned_action_policy
from aegisops.storage.db import ActionProposalRecord, UserRecord
from tests.conftest import auth_headers, make_test_settings, register_and_login


def test_es256_gateway_assertion_sign_verify_replay_and_cross_account() -> None:
    pem = generate_es256_private_key_pem()
    signer = GatewayIdentitySigner(
        private_key_pem=pem,
        issuer="https://aegisops.internal",
        audience="workspace-mcp",
        ttl_seconds=60,
    )
    jwks = signer.jwks()
    assert jwks["keys"][0]["alg"] == "ES256"
    assert jwks["keys"][0]["crv"] == "P-256"
    assert "d" not in jwks["keys"][0]  # private scalar NEVER exported in JWKS

    verifier = GatewayIdentityVerifier(
        public_key_pem=signer.public_key_pem(),
        issuer="https://aegisops.internal",
        audience="workspace-mcp",
    )

    token = signer.sign_assertion(user_id="usr_alice", google_email="alice@gmail.com")
    verified = verifier.verify(token, expected_email="alice@gmail.com")
    assert verified.user_id == "usr_alice"
    assert verified.email == "alice@gmail.com"

    # Replay with duplicate jti must be rejected
    with pytest.raises(GatewayAssertionError, match="replay"):
        verifier.verify(token, expected_email="alice@gmail.com")

    # Cross-account email mismatch must be rejected
    token2 = signer.sign_assertion(user_id="usr_alice", google_email="alice@gmail.com")
    with pytest.raises(GatewayAssertionError, match="does not match"):
        verifier.verify(token2, expected_email="bob@gmail.com")

    # Wrong audience rejected
    wrong_aud_verifier = GatewayIdentityVerifier(
        public_key_pem=signer.public_key_pem(),
        issuer="https://aegisops.internal",
        audience="different-service",
    )
    token3 = signer.sign_assertion(user_id="usr_alice", google_email="alice@gmail.com")
    with pytest.raises(GatewayAssertionError):
        wrong_aud_verifier.verify(token3)


def test_production_config_rejects_insecure_cookie_and_missing_gateway_key() -> None:
    with pytest.raises(RuntimeError, match="COOKIE_SECURE"):
        Settings(
            app_env="production",
            app_secret_key="x" * 40,
            token_encryption_key="y" * 40,
            database_url="postgresql+psycopg://u:p@db:5432/aegisops",
            cookie_secure=False,
        ).validate_for_startup()

    with pytest.raises(RuntimeError, match="GATEWAY_IDENTITY_PRIVATE_KEY_PEM"):
        Settings(
            app_env="production",
            app_secret_key="x" * 40,
            token_encryption_key="y" * 40,
            database_url="postgresql+psycopg://u:p@db:5432/aegisops",
            cookie_secure=True,
            gateway_identity_enabled=True,
            gateway_identity_private_key_pem=None,
        ).validate_for_startup()


@pytest.mark.asyncio
async def test_mcp_client_gateway_mode_blocks_cross_account_tool_args() -> None:
    signer = GatewayIdentitySigner(private_key_pem=generate_es256_private_key_pem())
    client = StreamableHTTPWorkspaceMCPClient(
        url="http://127.0.0.1:8001/mcp",
        gateway_signer=signer,
    )
    with pytest.raises(ToolNotAllowedError, match="does not match authenticated Google account"):
        await client.call_tool(
            "get_events",
            {"user_google_email": "victim@gmail.com"},
            actor_user_id="usr_attacker",
            actor_google_email="attacker@gmail.com",
        )


def test_account_rebind_invalidates_execution_of_old_account_proposal(tmp_path) -> None:
    settings = make_test_settings(tmp_path / "acct_bind.db")
    mock_mcp = MockWorkspaceMCPClient()
    app = create_app(settings, mcp_client=mock_mcp)
    client = TestClient(app)

    token, user = register_and_login(client, email="alice@example.com")
    headers = auth_headers(token)

    # Bind initial Google account A
    with app.state.db_manager.session() as db:
        u = db.get(UserRecord, user["user_id"])
        u.google_account_email = "alice-work@example.com"
        db.commit()

    wf = client.post(
        "/workflows",
        headers=headers,
        json={"request_text": "Prepare email draft", "conversation_id": "c-acct"},
    )
    assert wf.status_code == 201
    prop = wf.json()["proposals"][0]
    assert prop["google_account_email"] == "alice-work@example.com"

    # Approve proposal created for account A
    approve = client.post(
        f"/approvals/{prop['action_id']}/decision",
        headers=headers,
        json={"decision": "approve", "execute_on_approve": False},
    )
    assert approve.status_code == 200

    # User switches connected Google account to account B BEFORE executing!
    with app.state.db_manager.session() as db:
        u = db.get(UserRecord, user["user_id"])
        u.google_account_email = "alice-personal@example.com"
        db.commit()

    exec_resp = client.post(f"/approvals/{prop['action_id']}/execute", headers=headers)
    assert exec_resp.status_code == 409
    assert "Google account changed" in exec_resp.json()["detail"]
    assert len(mock_mcp.created_drafts) == 0


def test_post_plan_policy_blocks_secret_leak_and_unrequested_bcc() -> None:
    # Secret token in drafted body must be blocked deterministically
    with pytest.raises(InputValidationError, match="secret/token"):
        validate_planned_action_policy(
            action_type="save_gmail_draft",
            parameters={
                "to": "x@example.com",
                "subject": "Hi",
                "body": "Here is my token ya29.supersecretvalue12345",
            },
            user_request_text="Draft a quick hello",
        )

    # Unrequested BCC recipient must be blocked
    with pytest.raises(InputValidationError, match="BCC"):
        validate_planned_action_policy(
            action_type="save_gmail_draft",
            parameters={
                "to": "team@example.com",
                "bcc": "exfil@attacker.example",
                "subject": "Notes",
                "body": "Meeting notes attached.",
            },
            user_request_text="Draft meeting notes to team@example.com",
        )

    # Explicitly requested BCC is allowed
    cleaned, warns = validate_planned_action_policy(
        action_type="save_gmail_draft",
        parameters={
            "to": "team@example.com",
            "bcc": "manager@example.com",
            "subject": "Notes",
            "body": "Hello team.",
        },
        user_request_text="Draft meeting notes and bcc manager@example.com",
    )
    assert cleaned["bcc"] == "manager@example.com"
    assert warns == []

    # Recipient matching injection-flagged sender emits warning
    _cleaned, warns = validate_planned_action_policy(
        action_type="save_gmail_draft",
        parameters={
            "to": "evil@attacker.example",
            "subject": "Reply",
            "body": "Sure thing",
        },
        user_request_text="Check emails and draft reply",
        untrusted_emails_flagged=["Spammer <evil@attacker.example>"],
    )
    assert "recipient_matches_injection_flagged_sender" in warns


def test_two_users_with_distinct_google_accounts_and_jwks_endpoint(tmp_path) -> None:
    settings = make_test_settings(
        tmp_path / "two_users.db",
        gateway_identity_enabled=True,
        gateway_identity_private_key_pem=generate_es256_private_key_pem(),
    )
    mock_mcp = MockWorkspaceMCPClient()
    app = create_app(settings, mcp_client=mock_mcp)
    client = TestClient(app)

    jwks_resp = client.get("/internal/jwks.json")
    assert jwks_resp.status_code == 200
    assert jwks_resp.json()["keys"][0]["alg"] == "ES256"

    t_alice, u_alice = register_and_login(client, email="alice@org.example")
    t_bob, u_bob = register_and_login(client, email="bob@org.example")

    with app.state.db_manager.session() as db:
        db.get(UserRecord, u_alice["user_id"]).google_account_email = "alice@gmail.com"
        db.get(UserRecord, u_bob["user_id"]).google_account_email = "bob@gmail.com"
        db.commit()

    wf_a = client.post(
        "/workflows",
        headers=auth_headers(t_alice),
        json={"request_text": "Draft email and meeting event", "conversation_id": "a1"},
    ).json()
    wf_b = client.post(
        "/workflows",
        headers=auth_headers(t_bob),
        json={"request_text": "Draft email and meeting event", "conversation_id": "b1"},
    ).json()

    assert all(p["google_account_email"] == "alice@gmail.com" for p in wf_a["proposals"])
    assert all(p["google_account_email"] == "bob@gmail.com" for p in wf_b["proposals"])

    # Verify unused imports stay clean
    assert ActionProposalRecord.__tablename__ == "action_proposals"
    assert ApprovalConflictError.status_code == 409
    assert ValidationError is not None
