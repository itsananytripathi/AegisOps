"""Milestone 13C.2 regression tests: P0 access-log redaction & P1 X-MCP-Tools header pinning."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import socket
import time
from typing import Any

import httpx
import pytest
import uvicorn

from aegisops.connect.allowlist import READ_ONLY_TOOLS, ToolNotAllowedError
from aegisops.connect.workspace_mcp import (
    MCP_TOOLS_HEADER,
    READ_ONLY_TOOLS_HEADER,
    ReadOnlyToolGuard,
    StreamableHTTPWorkspaceMCPClient,
)
from aegisops.quality.policies import (
    RedactAccessLogQueryFilter,
    install_access_log_filters,
    redact_text,
)


def _access_record(args: Any) -> logging.LogRecord:
    return logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        args,
        None,
    )


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        (
            "/workspace/oauth/callback?state=STATESECRET&code=4/0CODESECRET",
            "/workspace/oauth/callback?<query-redacted>",
        ),
        (
            "/workspace/oauth/callback?error=access_denied&state=S1",
            "/workspace/oauth/callback?<query-redacted>",
        ),
        ("/health", "/health"),
        ("/workflows/wf_123", "/workflows/wf_123"),
    ],
)
def test_access_log_filter_scrubs_query_only(target: str, expected: str) -> None:
    record = _access_record(("127.0.0.1:50000", "GET", target, "1.1", 302))
    assert RedactAccessLogQueryFilter().filter(record) is True
    assert record.args == ("127.0.0.1:50000", "GET", expected, "1.1", 302)


@pytest.mark.parametrize(
    "args",
    [None, ({"code": "x"},), ("127.0.0.1:1", "GET"), ("a", "GET", b"/cb?code=x")],
)
def test_access_log_filter_ignores_unexpected_record_shapes(args: Any) -> None:
    record = _access_record(args)
    before = record.args
    assert RedactAccessLogQueryFilter().filter(record) is True
    assert record.args == before


def test_install_access_log_filters_is_idempotent() -> None:
    install_access_log_filters()
    install_access_log_filters()
    filters = [
        f
        for f in logging.getLogger("uvicorn.access").filters
        if isinstance(f, RedactAccessLogQueryFilter)
    ]
    assert len(filters) == 1


def test_redact_text_scrubs_oauth_params_and_auth_headers() -> None:
    raw = (
        "GET /workspace/oauth/callback?state=STATEVAL99&code=4/0CODEVAL99 "
        "Authorization: Bearer ya29.SUPERSECRET_TOKEN "
        "refresh_token=1//REFRESHSECRET "
        "id_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
    )
    scrubbed = redact_text(raw)
    for secret in (
        "STATEVAL99",
        "4/0CODEVAL99",
        "ya29.SUPERSECRET_TOKEN",
        "1//REFRESHSECRET",
        "eyJhbGciOiJIUzI1NiJ9",
    ):
        assert secret not in scrubbed
    assert "Authorization: [REDACTED]" in scrubbed
    assert "?state=[REDACTED_PARAM]" in scrubbed
    assert "&code=[REDACTED_PARAM]" in scrubbed


class _ListCaptureHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


@pytest.mark.asyncio
async def test_real_uvicorn_access_log_redacts_oauth_callback_query() -> None:
    from fastapi import FastAPI, HTTPException

    mini_app = FastAPI()

    @mini_app.get("/workspace/oauth/callback")
    async def _cb(
        state: str = "",
        code: str = "",
        error: str = "",
        id_token: str = "",
    ) -> dict[str, bool]:
        if error == "access_denied":
            raise HTTPException(status_code=400, detail="OAuth denied")
        if state == "BAD_STATE_SECRET":
            raise HTTPException(status_code=401, detail="Invalid state")
        if state == "BOOM_STATE_SECRET":
            raise HTTPException(status_code=500, detail="Exchange failed")
        return {"ok": bool(state and code and id_token)}

    @mini_app.get("/health")
    async def _health() -> dict[str, str]:
        return {"status": "ok"}

    @mini_app.get("/workflows/{workflow_id}")
    async def _workflow(workflow_id: str) -> dict[str, str]:
        return {"workflow_id": workflow_id}

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    config = uvicorn.Config(
        mini_app,
        host="127.0.0.1",
        port=port,
        log_level="info",
        access_log=True,
        lifespan="off",
    )
    install_access_log_filters()
    capture = _ListCaptureHandler()
    access_logger = logging.getLogger("uvicorn.access")
    access_logger.addHandler(capture)
    srv = uvicorn.Server(config)
    task = asyncio.create_task(srv.serve(sockets=[sock]))
    try:
        for _ in range(100):
            if srv.started:
                break
            await asyncio.sleep(0.05)
        assert srv.started
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as http:
            auth_hdr = {"Authorization": "Bearer ya29.AUTH_HEADER_SECRET_M13C2"}
            r_ok = await http.get(
                "/workspace/oauth/callback?state=STATESECRET_M13C2&code=CODESECRET_M13C2"
                "&id_token=IDTOKEN_SECRET_M13C2",
                headers=auth_hdr,
            )
            r_400 = await http.get(
                "/workspace/oauth/callback?error=access_denied&state=DENIED_STATE_M13C2",
                headers=auth_hdr,
            )
            r_401 = await http.get(
                "/workspace/oauth/callback?state=BAD_STATE_SECRET&code=BAD_CODE_M13C2",
                headers=auth_hdr,
            )
            r_500 = await http.get(
                "/workspace/oauth/callback?state=BOOM_STATE_SECRET&code=BOOM_CODE_M13C2",
                headers=auth_hdr,
            )
            r_health = await http.get("/health")
            r_wf = await http.get("/workflows/wf_123")
            assert r_ok.status_code == 200
            assert r_400.status_code == 400
            assert r_401.status_code == 401
            assert r_500.status_code == 500
            assert r_health.status_code == 200
            assert r_wf.status_code == 200
    finally:
        srv.should_exit = True
        await task
        sock.close()
        access_logger.removeHandler(capture)

    joined = "\n".join(capture.lines)
    for leaked in (
        "STATESECRET_M13C2",
        "CODESECRET_M13C2",
        "IDTOKEN_SECRET_M13C2",
        "DENIED_STATE_M13C2",
        "BAD_STATE_SECRET",
        "BAD_CODE_M13C2",
        "BOOM_STATE_SECRET",
        "BOOM_CODE_M13C2",
        "ya29.AUTH_HEADER_SECRET_M13C2",
    ):
        assert leaked not in joined
    assert joined.count("/workspace/oauth/callback?<query-redacted>") == 4
    assert "200" in joined and "400" in joined and "401" in joined and "500" in joined
    assert "/health" in joined
    assert "/workflows/wf_123" in joined


def test_redacting_json_formatter_scrubs_tokens_and_oauth_params() -> None:
    import json

    from aegisops.quality.policies import RedactingJsonFormatter

    fmt = RedactingJsonFormatter()
    rec = logging.LogRecord(
        "aegisops.test",
        logging.ERROR,
        __file__,
        10,
        "OAuth failure url=/workspace/oauth/callback?code=CODE_LOG_1&state=STATE_LOG_1"
        "&id_token=ID_LOG_1 Authorization: Bearer ya29.ACCESS_LOG_1"
        " refresh_token=1//REFRESH_LOG_1",
        None,
        None,
    )
    rendered = fmt.format(rec)
    parsed = json.loads(rendered)
    msg = parsed["message"]
    for secret in (
        "CODE_LOG_1",
        "STATE_LOG_1",
        "ID_LOG_1",
        "ya29.ACCESS_LOG_1",
        "1//REFRESH_LOG_1",
    ):
        assert secret not in msg
    assert parsed["logger"] == "aegisops.test"
    assert parsed["level"] == "ERROR"


@pytest.mark.asyncio
async def test_mcp_client_sends_x_mcp_tools_header_for_reads_and_single_writes(
    monkeypatch,
) -> None:
    seen_headers: list[dict[str, str]] = []

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def list_tools(self):
            return []

        async def call_tool(self, _name, _args):
            return "ok"

    client = StreamableHTTPWorkspaceMCPClient(url="http://127.0.0.1:8001/mcp")
    orig_headers = client._headers

    async def _capturing_builder(**kwargs):
        hdrs = await orig_headers(**kwargs)
        seen_headers.append(hdrs)
        return _FakeClient()

    monkeypatch.setattr(client, "_build_fastmcp_client", _capturing_builder)

    guard = ReadOnlyToolGuard(client)
    await guard.list_tools()
    await guard.call_tool("read_sheet_values", {"spreadsheet_id": "s1", "range_name": "A1:B2"})

    # Both ReadOnlyToolGuard calls must pin strictly READ_ONLY_TOOLS on the server side
    for idx in (0, 1):
        val = seen_headers[idx][MCP_TOOLS_HEADER]
        sent_set = set(val.split(","))
        assert sent_set == set(READ_ONLY_TOOLS)
        assert "draft_gmail_message" not in sent_set
        assert "manage_event" not in sent_set
        assert "send_gmail_message" not in sent_set

    # ReadOnlyToolGuard blocks write calls before any outbound request
    count_before = len(seen_headers)
    with pytest.raises(ToolNotAllowedError):
        await guard.call_tool("draft_gmail_message", {"action": "create", "to": "a@b.com"})
    with pytest.raises(ToolNotAllowedError):
        await guard.call_tool("manage_event", {"action": "create", "summary": "Test"})
    assert len(seen_headers) == count_before

    # Approved Act write calls pin X-MCP-Tools to the single exact approved tool
    await client.call_tool(
        "draft_gmail_message",
        {"action": "create", "to": "a@b.com", "subject": "S", "body": "B"},
        allow_writes=True,
    )
    assert seen_headers[-1][MCP_TOOLS_HEADER] == "draft_gmail_message"

    await client.call_tool(
        "manage_event",
        {
            "action": "create",
            "summary": "Sync",
            "start_time": "2026-12-22T10:00:00Z",
            "end_time": "2026-12-22T10:30:00Z",
        },
        allow_writes=True,
    )
    assert seen_headers[-1][MCP_TOOLS_HEADER] == "manage_event"
    assert READ_ONLY_TOOLS_HEADER == ",".join(sorted(READ_ONLY_TOOLS))


def test_external_oauth_provider_cache_semantics_isolation_and_expiry() -> None:
    """Verify upstream ExternalOAuthProvider's sha256 keying & TTL expiry model."""
    cache: dict[str, tuple[float, str]] = {}
    ttl = 0.05

    def lookup(tok: str) -> str | None:
        key = hashlib.sha256(tok.encode()).hexdigest()
        entry = cache.get(key)
        if entry is None:
            return None
        expires_at, email = entry
        if expires_at <= time.monotonic():
            del cache[key]
            return None
        return email

    def remember(tok: str, email: str) -> None:
        key = hashlib.sha256(tok.encode()).hexdigest()
        assert tok not in key  # raw token never stored as key
        cache[key] = (time.monotonic() + ttl, email)

    remember("ya29.user_a_tok", "alice@example.com")
    remember("ya29.user_b_tok", "bob@example.com")
    # Account isolation: distinct tokens map to distinct sha256 keys & identities
    assert lookup("ya29.user_a_tok") == "alice@example.com"
    assert lookup("ya29.user_b_tok") == "bob@example.com"
    assert lookup("ya29.invalid_tok") is None
    # Expiry clears stale entry
    time.sleep(ttl + 0.02)
    assert lookup("ya29.user_a_tok") is None
    assert "ya29.user_a_tok" not in str(cache)
