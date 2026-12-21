"""API route authorization sweep + Streamlit UI smoke tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.conftest import auth_headers, register_and_login

PROTECTED_ENDPOINTS: list[tuple[str, str]] = [
    ("GET", "/metrics"),
    ("GET", "/auth/me"),
    ("POST", "/auth/logout"),
    ("GET", "/workspace/oauth/start"),
    ("GET", "/workspace/oauth/callback?code=abc&state=xyz"),
    ("GET", "/workspace/status"),
    ("DELETE", "/workspace/disconnect"),
    ("POST", "/workflows"),
    ("GET", "/workflows"),
    ("GET", "/workflows/wf_nonexistent"),
    ("GET", "/approvals/pending"),
    ("GET", "/approvals/act_nonexistent"),
    ("POST", "/approvals/act_nonexistent/decision"),
    ("POST", "/approvals/act_nonexistent/execute"),
    ("GET", "/audit"),
]


@pytest.mark.parametrize(("method", "path"), PROTECTED_ENDPOINTS)
def test_every_protected_route_requires_authentication(
    client: TestClient, method: str, path: str
) -> None:
    resp = client.request(method, path)
    assert resp.status_code == 401, f"{method} {path} returned {resp.status_code}, expected 401"


def test_ready_returns_503_when_database_unavailable(app, client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(app.state.db_manager, "ping", lambda: False)
    resp = client.get("/ready")
    assert resp.status_code == 503
    assert resp.json()["database"] == "unavailable"


def test_security_response_headers_present(client: TestClient) -> None:
    token, _ = register_and_login(client)
    resp = client.get("/auth/me", headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Cache-Control") == "no-store"
    assert resp.headers.get("X-Correlation-ID")


def test_streamlit_auth_screen_renders_without_errors() -> None:
    from pathlib import Path

    from streamlit.testing.v1 import AppTest

    app_path = (
        Path(__file__).resolve().parents[2] / "src" / "aegisops" / "experience" / "streamlit_app.py"
    )
    at = AppTest.from_file(str(app_path))
    at.run(timeout=10)
    assert not at.exception
    assert len(at.tabs) == 2  # Sign in, Create account
    assert any("AegisOps" in t.value for t in at.title)
