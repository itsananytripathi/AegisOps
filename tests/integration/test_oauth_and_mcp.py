"""Integration tests for Google OAuth PKCE/CSRF flow and MCP HTTP client retry/boundary logic."""

from __future__ import annotations

import json
import urllib.parse

import httpx
import pytest
from fastapi.testclient import TestClient

from aegisops.auth.oauth import GoogleOAuthService, OAuthFlowError
from aegisops.connect.allowlist import ToolNotAllowedError
from aegisops.connect.workspace_mcp import (
    AmbiguousExecutionError,
    StreamableHTTPWorkspaceMCPClient,
)
from aegisops.storage.db import WorkspaceTokenRecord
from tests.conftest import auth_headers, register_and_login


@pytest.mark.asyncio
async def test_oauth_pkce_state_encryption_and_replay_protection(app, test_settings) -> None:
    # Mock Google token, userinfo, and revoke endpoints using httpx.MockTransport
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            body = urllib.parse.parse_qs(request.content.decode())
            assert body.get("code_verifier"), "PKCE code_verifier must be sent"
            return httpx.Response(
                200,
                json={
                    "access_token": "ya29.mock-access-token",
                    "refresh_token": "1//mock-refresh-token",
                    "expires_in": 3600,
                    "scope": "openid email https://www.googleapis.com/auth/gmail.readonly",
                },
            )
        if request.url.path == "/userinfo":
            return httpx.Response(
                200,
                json={"email": "alice.google@example.com", "email_verified": True},
            )
        if request.url.path == "/revoke":
            return httpx.Response(200, json={})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    mock_http = httpx.AsyncClient(transport=transport)
    test_settings.google_token_url = "https://mock.google/token"
    test_settings.google_userinfo_url = "https://mock.google/userinfo"
    test_settings.google_revoke_url = "https://mock.google/revoke"
    oauth = GoogleOAuthService(test_settings, http_client=mock_http)

    client = TestClient(app)
    token, user = register_and_login(client, email="oauthuser@example.com")

    with app.state.db_manager.session() as db:
        auth_url, state = oauth.build_authorization_url(db, user_id=user["user_id"])
        parsed = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
        assert parsed["code_challenge_method"] == ["S256"]
        assert parsed["state"] == [state]
        # Must NOT request overbroad mail.google.com scope
        assert "mail.google.com" not in parsed["scope"][0]
        assert "gmail.modify" not in parsed["scope"][0]
        assert "gmail.send" not in parsed["scope"][0]

        # Complete callback
        row = await oauth.exchange_code(
            db, code="mock-auth-code", state=state, expected_user_id=user["user_id"]
        )
        assert row.google_email == "alice.google@example.com"

        # Verify encrypted at rest (raw plaintext tokens never stored)
        stored = db.query(WorkspaceTokenRecord).filter_by(user_id=user["user_id"]).one()
        assert "ya29.mock-access-token" not in stored.encrypted_access_token
        assert "1//mock-refresh-token" not in stored.encrypted_refresh_token

        # Replaying consumed CSRF state MUST fail
        with pytest.raises(OAuthFlowError, match="already been used"):
            await oauth.exchange_code(
                db, code="mock-auth-code", state=state, expected_user_id=user["user_id"]
            )

        # Cross-user state hijacking MUST fail
        _, state2 = oauth.build_authorization_url(db, user_id=user["user_id"])
        with pytest.raises(OAuthFlowError, match="does not belong"):
            await oauth.exchange_code(
                db, code="mock-auth-code", state=state2, expected_user_id="usr_attacker"
            )

        # Disconnect revokes & deletes local encrypted token row
        assert await oauth.revoke_and_disconnect(db, user_id=user["user_id"]) is True
        assert oauth.get_status(db, user_id=user["user_id"])["connected"] is False

    await mock_http.aclose()


def test_oauth_callback_denial_and_missing_params_handled_cleanly(client: TestClient) -> None:
    token, _ = register_and_login(client, email="canceluser@example.com")
    denied = client.get(
        "/workspace/oauth/callback?error=access_denied&state=abc",
        headers=auth_headers(token),
    )
    assert denied.status_code == 400
    assert "access_denied" in denied.json()["detail"]

    missing = client.get(
        "/workspace/oauth/callback",
        headers=auth_headers(token),
    )
    assert missing.status_code == 400
    assert "Missing required" in missing.json()["detail"]

    # Unauthenticated callback (fresh client, no cookie) with bogus state fails closed (401)
    bogus = TestClient(client.app).get("/workspace/oauth/callback?code=abc&state=does-not-exist")
    assert bogus.status_code == 401


@pytest.mark.asyncio
async def test_oauth_callback_succeeds_on_cross_port_browser_redirect_with_valid_state(
    app, test_settings
) -> None:
    """Simulates Streamlit (8501) -> Google -> API callback (8000) without browser cookie."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "ya29.browser-mock-token",
                    "refresh_token": "1//browser-mock-refresh",
                    "expires_in": 3600,
                    "scope": "openid email https://www.googleapis.com/auth/gmail.readonly",
                },
            )
        if request.url.path == "/userinfo":
            return httpx.Response(200, json={"email": "sandbox@gmail.com", "email_verified": True})
        return httpx.Response(404)

    test_settings.google_token_url = "https://mock.google/token"
    test_settings.google_userinfo_url = "https://mock.google/userinfo"
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    oauth = GoogleOAuthService(test_settings, http_client=mock_http)
    from aegisops.main import create_app

    cb_app = create_app(test_settings, oauth_service=oauth)
    cb_client = TestClient(cb_app)

    token, user = register_and_login(cb_client, email="stuser@example.com")
    start_resp = cb_client.get("/workspace/oauth/start", headers=auth_headers(token))
    assert start_resp.status_code == 200
    state = start_resp.json()["state"]

    # Browser arrives from Google WITHOUT Authorization header or cookie
    fresh_browser_client = TestClient(cb_app)
    cb_resp = fresh_browser_client.get(f"/workspace/oauth/callback?code=authcode123&state={state}")
    assert cb_resp.status_code == 200, cb_resp.text
    assert cb_resp.json()["google_email"] == "sandbox@gmail.com"

    # Replaying that same state without cookie fails closed
    replay = fresh_browser_client.get(f"/workspace/oauth/callback?code=authcode123&state={state}")
    assert replay.status_code == 400

    # Verify bound strictly to the user who initiated /workspace/oauth/start
    status_resp = cb_client.get("/workspace/status", headers=auth_headers(token))
    assert status_resp.json()["connected"] is True
    assert status_resp.json()["google_email"] == "sandbox@gmail.com"
    _ = user
    await mock_http.aclose()


@pytest.mark.asyncio
async def test_streamable_http_mcp_client_enforces_allowlist_and_timeout_safety(
    monkeypatch,
) -> None:
    mcp_client = StreamableHTTPWorkspaceMCPClient(
        url="http://127.0.0.1:8001/mcp",
        auth_token="internal-token",
        timeout_seconds=1.0,
        max_retries=2,
        backoff_base=0.01,
    )

    # Blocked tool rejected before any network call
    with pytest.raises(ToolNotAllowedError):
        await mcp_client.call_tool("send_gmail_message", {"to": "a@b.com"}, allow_writes=True)

    # Timeout on write tool raises AmbiguousExecutionError after EXACTLY 1 attempt
    attempts = {"count": 0}

    class _FakeTimeoutClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def call_tool(self, name, args):
            attempts["count"] += 1
            raise TimeoutError("simulated timeout")

    async def _fake_client(**_kwargs):
        return _FakeTimeoutClient()

    monkeypatch.setattr(mcp_client, "_build_fastmcp_client", _fake_client)
    with pytest.raises(AmbiguousExecutionError):
        await mcp_client.call_tool(
            "draft_gmail_message",
            {"action": "create", "user_google_email": "a@b.com", "to": "x@y.com"},
            allow_writes=True,
        )
    assert attempts["count"] == 1

    # Read-only timeout retries up to max_retries + 1 (3 attempts)
    attempts["count"] = 0
    with pytest.raises(Exception):
        await mcp_client.call_tool("get_events", {"user_google_email": "a@b.com"})
    assert attempts["count"] == 3
    _ = json.dumps({"ok": True})  # sanity import check
    _ = auth_headers("x")
