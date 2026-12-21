"""Regression tests for M13C diagnosis fixes: widget keys, read-failure visibility, MCP errors."""

from __future__ import annotations

import pytest

from aegisops.act.dispatcher import _extract_resource_id
from aegisops.connect.allowlist import ToolNotAllowedError
from aegisops.connect.workspace_mcp import (
    MockWorkspaceMCPClient,
    ReadOnlyToolGuard,
    StreamableHTTPWorkspaceMCPClient,
    WorkspaceMCPError,
)
from aegisops.see.context import WorkspaceContext
from aegisops.see.retriever import (
    WorkspaceContextRetriever,
    parse_calendar_events_text,
    parse_freebusy_text,
    parse_gmail_batch_text,
    parse_gmail_search_text,
    parse_sheet_tsv,
)
from aegisops.sense.models import IdentityContext, NormalizedIntent
from aegisops.think.planner import DeterministicPlanner


def test_streamlit_proposal_widget_keys_unique_and_deterministic() -> None:
    from aegisops.experience.streamlit_app import _proposal_widget_key

    p1_v1 = {"workflow_id": "wf_1", "action_id": "act_a", "version": 1}
    p1_v2 = {"workflow_id": "wf_1", "action_id": "act_a", "version": 2}
    p2_v1 = {"workflow_id": "wf_1", "action_id": "act_b", "version": 1}

    # Same widget in same context is deterministic across reruns
    assert _proposal_widget_key("pending", p1_v1, "approve_exec") == _proposal_widget_key(
        "pending", p1_v1, "approve_exec"
    )

    # All combinations across contexts, proposals, versions, and button types are globally unique
    keys = [
        _proposal_widget_key(ctx, prop, btn)
        for ctx in ("task", "pending", "history")
        for prop in (p1_v1, p1_v2, p2_v1)
        for btn in ("approve_exec", "approve", "reject", "edit_json", "save_edit", "exec")
    ]
    assert len(keys) == len(set(keys))


def test_streamlit_renders_same_proposal_in_multiple_tabs_without_duplicate_key() -> None:
    from pathlib import Path

    from streamlit.testing.v1 import AppTest

    app_path = (
        Path(__file__).resolve().parents[2] / "src" / "aegisops" / "experience" / "streamlit_app.py"
    )
    source = app_path.read_text()
    harness = (
        f"{source}\n"
        "_p = {\n"
        "  'workflow_id': 'wf_1', 'action_id': 'act_1', 'action_type': 'save_gmail_draft',\n"
        "  'version': 1, 'google_account_email': 's@example.com', 'approval_status': 'pending',\n"
        "  'execution_status': 'not_started', 'expires_at': '2026-12-30T00:00:00Z',\n"
        "  'parameters_sha256': '" + ("a" * 64) + "', 'idempotency_key': 'idem_1',\n"
        "  'parameters': {'to': 'a@b.com', 'subject': 'Hi', 'body': 'Body'},\n"
        "}\n"
        "_render_proposal_card('tok', _p, context='task')\n"
        "_render_proposal_card('tok', _p, context='pending')\n"
        "_render_proposal_card('tok', _p, context='history')\n"
    )
    at = AppTest.from_string(harness)
    at.run(timeout=10)
    assert not at.exception, f"Duplicate key or render error: {at.exception}"


@pytest.mark.asyncio
async def test_read_failures_are_distinct_from_empty_results() -> None:
    mcp = MockWorkspaceMCPClient(
        fail_next_tool={
            "read_sheet_values": WorkspaceMCPError("HTTP 401 invalid_token"),
            "search_gmail_messages": WorkspaceMCPError("HTTP 403 insufficient_scope"),
        }
    )
    retriever = WorkspaceContextRetriever(ReadOnlyToolGuard(mcp))
    intent = NormalizedIntent(
        request_text="Read sheet and gmail and calendar",
        needs_sheets=True,
        needs_gmail=True,
        needs_calendar=True,
        spreadsheet_id="sheet-123",
        calendar_time_min="2026-12-21T00:00:00Z",
        calendar_time_max="2026-12-28T00:00:00Z",
    )
    identity = IdentityContext(
        user_id="u1", email="a@example.com", google_account_email="a@example.com"
    )
    ctx = await retriever.retrieve(intent, identity)

    assert any("sheets_retrieval_failed" in e and "401" in e for e in ctx.retrieval_errors)
    assert any("gmail_retrieval_failed" in e and "403" in e for e in ctx.retrieval_errors)
    # Calendar succeeded with zero events -> NOT listed in retrieval_errors
    assert not any("calendar_retrieval_failed" in e for e in ctx.retrieval_errors)

    plan = DeterministicPlanner().plan(intent, ctx, identity)
    assert "Read errors occurred" in plan.summary
    assert "sheets_retrieval_failed" in plan.summary


@pytest.mark.asyncio
async def test_structured_mcp_error_redacts_secrets(monkeypatch) -> None:
    class _FakeErr(Exception):
        code = -32001
        status_code = 401

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def call_tool(self, name, args):
            raise _FakeErr("Bad token Bearer ya29.secret_value_should_be_redacted")

    async def _fake_builder(**_kwargs):
        return _FakeClient()

    client = StreamableHTTPWorkspaceMCPClient(url="http://127.0.0.1:8001/mcp")
    monkeypatch.setattr(client, "_build_fastmcp_client", _fake_builder)

    with pytest.raises(WorkspaceMCPError) as exc_info:
        await client.call_tool("get_events", {"user_google_email": "a@example.com"})
    msg = str(exc_info.value)
    assert "code=-32001" in msg
    assert "status=401" in msg
    assert "ya29.secret_value_should_be_redacted" not in msg
    assert isinstance(WorkspaceContext(), WorkspaceContext)


@pytest.mark.asyncio
async def test_delegated_oauth21_strips_user_google_email_and_blocks_cross_account(
    monkeypatch,
) -> None:
    captured: list[tuple[str, dict]] = []

    class _FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def call_tool(self, name, args):
            captured.append((name, dict(args)))
            return "No events found in calendar 'primary' for a@example.com."

    async def _fake_builder(**_kwargs):
        return _FakeClient()

    async def _fake_token_provider(_user_id: str) -> str:
        return "ya29.synthetic_delegated_token"

    client = StreamableHTTPWorkspaceMCPClient(
        url="http://127.0.0.1:8001/mcp",
        access_token_provider=_fake_token_provider,
    )
    monkeypatch.setattr(client, "_build_fastmcp_client", _fake_builder)

    # Matching account succeeds and omits user_google_email on the wire
    await client.call_tool(
        "get_events",
        {"user_google_email": "a@example.com", "calendar_id": "primary"},
        actor_user_id="u1",
        actor_google_email="a@example.com",
    )
    assert len(captured) == 1
    assert "user_google_email" not in captured[0][1]
    assert captured[0][1]["calendar_id"] == "primary"

    # Cross-account mismatch is blocked BEFORE any outbound MCP call
    with pytest.raises(ToolNotAllowedError):
        await client.call_tool(
            "get_events",
            {"user_google_email": "victim@example.com", "calendar_id": "primary"},
            actor_user_id="u1",
            actor_google_email="a@example.com",
        )
    assert len(captured) == 1

    # Missing actor_user_id fails closed
    with pytest.raises(WorkspaceMCPError):
        await client.call_tool(
            "get_events",
            {"calendar_id": "primary"},
        )


def test_parse_upstream_v2102_text_responses() -> None:
    sheet_text = (
        "Successfully read 3 rows from range 'A1:D5' in spreadsheet s1 for u@example.com:\n"
        "Each line: sheet row number, then tab-separated cells from column A.\n"
        "1\tClient Name\tEmail\tTopic\tStatus\n"
        "2\tAsha Rao\tasha@example.com\tQ1 Review\tPending\n"
        "3\tDev Patel\tdev@example.com\tSync\tPending\n"
    )
    rows = parse_sheet_tsv(sheet_text)
    assert len(rows) == 2
    assert rows[0]["_row"] == "2"
    assert rows[0]["Client Name"] == "Asha Rao"
    assert rows[1]["Email"] == "dev@example.com"
    assert parse_sheet_tsv("No data found in range 'A1:D5' for u@example.com.") == []

    gmail_search = (
        "Found 2 messages matching 'meeting':\n\n"
        "📧 MESSAGES:\n"
        "  1. Message ID: msg_101\n"
        "     Subject: Weekly Sync\n"
        "     From: asha@example.com\n"
        "     Date: Mon, 21 Dec 2026 10:00:00 +0000\n"
        "     Snippet: Let us meet tomorrow.\n"
        "     Thread ID: thr_101\n\n"
        "  2. Message ID: msg_102\n"
        "     Subject: Q1 Agenda\n"
        "     From: dev@example.com\n"
        "     Date: Mon, 21 Dec 2026 11:00:00 +0000\n"
        "     Thread ID: thr_102\n\n"
        "💡 USAGE:\n"
        "  • Pass the Message IDs\n"
    )
    hits = parse_gmail_search_text(gmail_search)
    assert [h["id"] for h in hits] == ["msg_101", "msg_102"]
    assert hits[0]["subject"] == "Weekly Sync"
    assert hits[0]["thread_id"] == "thr_101"
    assert parse_gmail_search_text("No messages found for query: 'none'") == []

    gmail_batch = (
        "Retrieved 2 messages:\n\n"
        "Message ID: msg_101\n"
        "Subject: Weekly Sync\n"
        "From: asha@example.com\n"
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\n"
        "Web Link: https://mail.google.com/mail/u/0/#all/msg_101\n\n"
        "--- BODY ---\n"
        "Hi team, agenda attached.\n"
        "\n---\n\n"
        "Message ID: msg_102\n"
        "Subject: Q1 Agenda\n"
        "From: dev@example.com\n"
        "Date: Mon, 21 Dec 2026 11:00:00 +0000\n"
        "Web Link: https://mail.google.com/mail/u/0/#all/msg_102\n\n"
        "--- BODY ---\n"
        "Here are Q1 topics.\n"
    )
    msgs = parse_gmail_batch_text(gmail_batch)
    assert [m["id"] for m in msgs] == ["msg_101", "msg_102"]
    assert msgs[0]["body"] == "Hi team, agenda attached."

    events_text = (
        "Successfully retrieved 1 events from calendar 'primary' for u@example.com:\n"
        '- "Q1 Review" (Starts: 2026-12-22T10:00:00Z, Ends: 2026-12-22T11:00:00Z) '
        "ID: evt_abc123 | Link: https://calendar.google.com/event\n"
    )
    events = parse_calendar_events_text(events_text)
    assert len(events) == 1
    assert events[0]["id"] == "evt_abc123"
    assert events[0]["summary"] == "Q1 Review"
    assert parse_calendar_events_text("No events found in calendar 'primary'.") == []

    fb_busy = (
        "Free/Busy information for u@example.com:\n"
        "Time range: 2026-12-21T00:00:00Z to 2026-12-28T00:00:00Z\n\n"
        "Calendar: primary\n"
        "  Busy periods: 1\n"
        "    - 2026-12-22T10:00:00Z to 2026-12-22T11:00:00Z\n"
    )
    assert parse_freebusy_text(fb_busy) == [
        {"start": "2026-12-22T10:00:00Z", "end": "2026-12-22T11:00:00Z"}
    ]
    fb_free = (
        "Free/Busy information for u@example.com:\n"
        "Calendar: primary\n"
        "  Status: Free (no busy periods)\n"
    )
    assert parse_freebusy_text(fb_free) == []

    assert _extract_resource_id("Draft created! Draft ID: r123456789") == "r123456789"
    assert _extract_resource_id("Successfully created event\n- Event ID: evt_999\n") == "evt_999"
    assert (
        _extract_resource_id(
            "Successfully created event 'Demo' for a@b.com. "
            "Link: https://www.google.com/calendar/event?eid=c2ZvZzRvNzBxcXE0\n"
        )
        == "c2ZvZzRvNzBxcXE0"
    )
