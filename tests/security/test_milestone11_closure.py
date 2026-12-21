"""Milestone 11 security closure regression tests.

Covers:
- Gmail send, Sheets write, Calendar update/delete blocked
- Overbroad OAuth scope rejection
- Token refresh failure & revoked Google authorization handling
- Cross-user encrypted token isolation
- Distributed gateway `jti` replay rejection across TWO independent verifier instances
- Clock-skew leeway and legitimate retry with fresh `jti`
- Delegated short-lived access token injection (never refresh token)
- Minimal MVP scopes omit `drive.readonly` and `https://mail.google.com/`
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from aegisops.auth.gateway import (
    DatabaseJtiReplayStore,
    GatewayAssertionError,
    GatewayIdentitySigner,
    GatewayIdentityVerifier,
    generate_es256_private_key_pem,
)
from aegisops.auth.oauth import GoogleOAuthService, OAuthFlowError, validate_granted_scopes
from aegisops.config import GOOGLE_MVP_SCOPES
from aegisops.connect.allowlist import ToolNotAllowedError, validate_tool_call
from aegisops.connect.workspace_mcp import StreamableHTTPWorkspaceMCPClient
from tests.conftest import make_test_settings, register_and_login


def test_minimal_mvp_scopes_exclude_drive_and_send_and_modify() -> None:
    assert "https://www.googleapis.com/auth/drive.readonly" not in GOOGLE_MVP_SCOPES
    assert "https://www.googleapis.com/auth/drive" not in GOOGLE_MVP_SCOPES
    assert "https://mail.google.com/" not in GOOGLE_MVP_SCOPES
    assert "https://www.googleapis.com/auth/gmail.modify" not in GOOGLE_MVP_SCOPES
    assert "https://www.googleapis.com/auth/gmail.send" not in GOOGLE_MVP_SCOPES
    assert "https://www.googleapis.com/auth/spreadsheets" not in GOOGLE_MVP_SCOPES
    assert "https://www.googleapis.com/auth/calendar" not in GOOGLE_MVP_SCOPES


@pytest.mark.parametrize(
    "bad_scope",
    [
        "https://mail.google.com/",
        "https://www.googleapis.com/auth/gmail.modify",
        "https://www.googleapis.com/auth/gmail.send",
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/calendar",
        "https://www.googleapis.com/auth/drive",
    ],
)
def test_oauth_scope_validator_rejects_overbroad_scopes(bad_scope: str) -> None:
    with pytest.raises(OAuthFlowError, match="forbidden OAuth scope"):
        validate_granted_scopes(["openid", "email", bad_scope])


def test_write_denylist_blocks_send_sheet_write_and_calendar_mutations() -> None:
    for tool, args in [
        ("send_gmail_message", {"to": "x@y.com", "subject": "hi", "body": "no"}),
        ("modify_sheet_values", {"spreadsheet_id": "s1", "range_name": "A1"}),
        ("create_spreadsheet", {"title": "evil"}),
        ("manage_event", {"action": "update", "event_id": "e1"}),
        ("manage_event", {"action": "delete", "event_id": "e1"}),
        ("manage_event", {"action": "move", "event_id": "e1"}),
        ("manage_calendar", {"action": "delete"}),
    ]:
        with pytest.raises(ToolNotAllowedError):
            validate_tool_call(tool, args, allow_writes=True)


@pytest.mark.asyncio
async def test_token_refresh_failure_and_cross_user_token_isolation(tmp_path) -> None:
    def failing_refresh_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(404)

    settings = make_test_settings(
        tmp_path / "oauth_tokens.db",
        google_token_url="https://mock.google/token",
    )
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(failing_refresh_handler))
    oauth = GoogleOAuthService(settings, http_client=mock_http)

    from aegisops.main import create_app

    app = create_app(settings, oauth_service=oauth)
    client = TestClient(app)
    _t1, alice = register_and_login(client, email="alice@example.com")
    _t2, bob = register_and_login(client, email="bob@example.com")

    with app.state.db_manager.session() as db:
        # Store expired token for Alice (refresh fails with invalid_grant / revoked)
        oauth.store_tokens(
            db,
            user_id=alice["user_id"],
            google_email="alice@gmail.com",
            access_token="ya29.expired",
            refresh_token="1//revoked-refresh",
            scopes=list(GOOGLE_MVP_SCOPES),
            expires_at=datetime.now(UTC) - timedelta(minutes=5),
        )
        with pytest.raises(OAuthFlowError, match="Failed to refresh"):
            await oauth.get_valid_access_token(db, user_id=alice["user_id"])

        # Cross-user token isolation: Bob has NO token even though Alice does
        assert oauth.get_status(db, user_id=bob["user_id"])["connected"] is False
        with pytest.raises(OAuthFlowError, match="No Google Workspace account"):
            await oauth.get_valid_access_token(db, user_id=bob["user_id"])

    await mock_http.aclose()


def test_distributed_gateway_jti_replay_across_two_verifier_instances(tmp_path) -> None:
    from aegisops.storage.db import DatabaseManager

    db_mgr = DatabaseManager(f"sqlite:///{tmp_path / 'jti.db'}")
    db_mgr.create_schema()
    try:
        pem = generate_es256_private_key_pem()
        signer = GatewayIdentitySigner(
            private_key_pem=pem,
            issuer="https://aegisops.internal",
            audience="workspace-mcp",
            ttl_seconds=60,
        )
        # Simulate TWO separate MCP gateway replicas sharing the same DB replay store
        store_a = DatabaseJtiReplayStore(db_mgr)
        store_b = DatabaseJtiReplayStore(db_mgr)
        verifier_a = GatewayIdentityVerifier(
            public_key_pem=signer.public_key_pem(),
            issuer="https://aegisops.internal",
            audience="workspace-mcp",
            leeway_seconds=30,
            replay_store=store_a,
        )
        verifier_b = GatewayIdentityVerifier(
            public_key_pem=signer.public_key_pem(),
            issuer="https://aegisops.internal",
            audience="workspace-mcp",
            leeway_seconds=30,
            replay_store=store_b,
        )

        # Instance A accepts fresh assertion
        assertion = signer.sign_assertion(user_id="usr_1", google_email="alice@gmail.com")
        ident = verifier_a.verify(assertion, expected_email="alice@gmail.com")
        assert ident.email == "alice@gmail.com"

        # Instance B MUST reject replayed assertion with the same jti
        with pytest.raises(GatewayAssertionError, match="replay"):
            verifier_b.verify(assertion, expected_email="alice@gmail.com")

        # Legitimate retry minting a fresh assertion (new jti) succeeds on Instance B
        fresh_retry = signer.sign_assertion(user_id="usr_1", google_email="alice@gmail.com")
        ident2 = verifier_b.verify(fresh_retry, expected_email="alice@gmail.com")
        assert ident2.jti != ident.jti
    finally:
        db_mgr.dispose()


@pytest.mark.asyncio
async def test_delegated_access_token_header_never_sends_refresh_token() -> None:
    seen_users: list[str] = []

    async def _provider(user_id: str) -> str:
        seen_users.append(user_id)
        return "ya29.short-lived-access-only"

    client = StreamableHTTPWorkspaceMCPClient(
        url="http://127.0.0.1:8001/mcp",
        access_token_provider=_provider,
    )
    headers = await client._headers(actor_user_id="usr_alice", actor_google_email="alice@gmail.com")
    assert headers["Authorization"] == "Bearer ya29.short-lived-access-only"
    assert seen_users == ["usr_alice"]
