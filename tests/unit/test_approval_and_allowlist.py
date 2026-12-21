"""Unit tests for tool allowlists, approval models, crypto, and planner."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from aegisops.approval.models import validate_and_normalize_parameters
from aegisops.connect.allowlist import ToolNotAllowedError, validate_tool_call
from aegisops.see.context import WorkspaceContext
from aegisops.see.retriever import parse_sheet_tsv
from aegisops.sense.models import IdentityContext, NormalizedIntent
from aegisops.storage.crypto import (
    SecretCipher,
    canonical_parameters_hash,
    generate_pkce_pair,
    hash_password,
    verify_password,
)
from aegisops.think.planner import DeterministicPlanner


def test_allowlist_blocks_send_and_destructive_tools() -> None:
    for blocked in (
        "send_gmail_message",
        "modify_sheet_values",
        "create_spreadsheet",
        "manage_calendar",
        "modify_gmail_message_labels",
        "unknown_shell_tool",
    ):
        with pytest.raises(ToolNotAllowedError):
            validate_tool_call(blocked, {}, allow_writes=True)


def test_allowlist_blocks_write_tools_when_allow_writes_false() -> None:
    for tool in ("draft_gmail_message", "manage_event"):
        with pytest.raises(ToolNotAllowedError):
            validate_tool_call(tool, {"action": "create"}, allow_writes=False)


def test_allowlist_restricts_write_tools_to_create_action_only() -> None:
    for bad_action in ("update", "delete", "move", "rsvp"):
        with pytest.raises(ToolNotAllowedError):
            validate_tool_call("manage_event", {"action": bad_action}, allow_writes=True)
        with pytest.raises(ToolNotAllowedError):
            validate_tool_call("draft_gmail_message", {"action": bad_action}, allow_writes=True)

    assert (
        validate_tool_call("manage_event", {"action": "create"}, allow_writes=True)["action"]
        == "create"
    )
    assert (
        validate_tool_call("draft_gmail_message", {"action": "create"}, allow_writes=True)["action"]
        == "create"
    )


def test_canonical_hash_deterministic_and_sensitive_to_edits() -> None:
    p1 = {"b": 2, "a": 1, "attendees": ["alice@example.com"]}
    p2 = {"a": 1, "b": 2, "attendees": ["alice@example.com"]}
    p3 = {"a": 1, "b": 2, "attendees": ["mallory@example.com"]}
    assert canonical_parameters_hash(p1) == canonical_parameters_hash(p2)
    assert canonical_parameters_hash(p1) != canonical_parameters_hash(p3)


def test_calendar_event_params_validate_interval_and_timezone() -> None:
    normalized = validate_and_normalize_parameters(
        "create_calendar_event",
        {
            "summary": "Sync",
            "start_time": "2026-12-22T10:00:00Z",
            "end_time": "2026-12-22T10:30:00Z",
            "timezone": "Asia/Kolkata",
            "attendees": ["B@Example.com", "a@example.com"],
        },
    )
    assert normalized["attendees"] == ["a@example.com", "b@example.com"]

    with pytest.raises(ValidationError):
        validate_and_normalize_parameters(
            "create_calendar_event",
            {
                "summary": "Backwards",
                "start_time": "2026-12-22T11:00:00Z",
                "end_time": "2026-12-22T10:00:00Z",
                "timezone": "UTC",
            },
        )


def test_fernet_cipher_and_scrypt_and_pkce() -> None:
    cipher = SecretCipher("super-secret-master-key-for-testing-123456")
    encrypted = cipher.encrypt("1//refresh-token-value")
    assert "refresh-token-value" not in encrypted
    assert cipher.decrypt(encrypted) == "1//refresh-token-value"

    wrong_cipher = SecretCipher("completely-different-master-key-987654321")
    with pytest.raises(ValueError):
        wrong_cipher.decrypt(encrypted)

    hashed = hash_password("CorrectHorseBatteryStaple!")
    assert verify_password("CorrectHorseBatteryStaple!", hashed) is True
    assert verify_password("WrongPassword!", hashed) is False

    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert verifier != challenge


def test_parse_sheet_tsv_and_deterministic_planner_avoids_busy_slot() -> None:
    raw = (
        "Row\tName\tEmail\tTopic\tPreferred_Time\tStatus\n"
        "2\tAsha\tasha@example.com\tDesign Review\t2026-12-22T10:00:00Z\tPending\n"
    )
    rows = parse_sheet_tsv(raw)
    assert len(rows) == 1
    assert rows[0]["Email"] == "asha@example.com"

    intent = NormalizedIntent(
        request_text="Prepare draft and meeting",
        wants_email_draft=True,
        wants_calendar_event=True,
        calendar_time_min="2026-12-22T00:00:00Z",
        calendar_time_max="2026-12-29T00:00:00Z",
        timezone="UTC",
    )
    ctx = WorkspaceContext(
        sheet_rows=rows,
        busy_slots=[{"start": "2026-12-22T10:00:00Z", "end": "2026-12-22T10:30:00Z"}],
    )
    identity = IdentityContext(
        user_id="u1",
        email="alice@example.com",
        google_account_email="alice@example.com",
        timezone="UTC",
    )
    plan = DeterministicPlanner().plan(intent, ctx, identity)
    assert len(plan.planned_actions) == 2
    cal_action = next(a for a in plan.planned_actions if a.action_type == "create_calendar_event")
    # Preferred 10:00-10:30 was busy -> shifted to 10:30-11:00
    assert cal_action.parameters["start_time"] == "2026-12-22T10:30:00Z"
    assert cal_action.parameters["end_time"] == "2026-12-22T11:00:00Z"
