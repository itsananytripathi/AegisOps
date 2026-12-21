"""Sense layer: request validation, identity binding, and deterministic intent normalization."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aegisops.quality.policies import detect_prompt_injection, validate_user_request_text
from aegisops.sense.models import IdentityContext, NormalizedIntent, UserRequest

_SHEET_URL_RE = re.compile(r"/spreadsheets/d/([a-zA-Z0-9_-]{10,})")
_SAFE_RANGE_RE = re.compile(r"^[A-Za-z0-9_ '!:\$]{1,128}$")


def resolve_timezone(candidate: str | None, fallback: str = "UTC") -> str:
    """Validate an IANA timezone name, falling back cleanly."""
    for tz_name in (candidate, fallback, "UTC"):
        if not tz_name:
            continue
        try:
            ZoneInfo(tz_name)
            return tz_name
        except ZoneInfoNotFoundError:
            continue
    return "UTC"


def extract_spreadsheet_id(request: UserRequest) -> str | None:
    """Extract Google Sheet ID from explicit field or URL inside request text."""
    if request.spreadsheet_id:
        raw = request.spreadsheet_id.strip()
        match = _SHEET_URL_RE.search(raw)
        return match.group(1) if match else raw
    match = _SHEET_URL_RE.search(request.request_text)
    return match.group(1) if match else None


def normalize_sheet_range(raw_range: str | None) -> str:
    if not raw_range:
        return "A1:Z50"
    cleaned = raw_range.strip()
    if not _SAFE_RANGE_RE.match(cleaned):
        raise ValueError("Invalid Google Sheet A1 range format")
    return cleaned


def normalize_request(
    request: UserRequest,
    identity: IdentityContext,
    *,
    now: datetime | None = None,
) -> NormalizedIntent:
    """Validate and normalize a user request with server-verified identity context."""
    cleaned_text = validate_user_request_text(request.request_text)
    lower = cleaned_text.lower()
    warnings = detect_prompt_injection(cleaned_text)

    sheet_id = extract_spreadsheet_id(request)
    sheet_range = normalize_sheet_range(request.sheet_range)
    tz = resolve_timezone(request.timezone, identity.timezone)

    ref_now = (now or datetime.now(UTC)).astimezone(UTC)
    time_min = request.calendar_time_min or ref_now.replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )
    time_max = request.calendar_time_max or (ref_now + timedelta(days=7)).replace(
        microsecond=0
    ).isoformat().replace("+00:00", "Z")

    needs_sheets = bool(sheet_id) or any(
        k in lower for k in ("sheet", "spreadsheet", "row", "pending")
    )
    needs_gmail = bool(request.gmail_query) or any(
        k in lower for k in ("gmail", "email", "mail", "draft", "message", "context", "thread")
    )
    needs_calendar = any(
        k in lower
        for k in ("calendar", "availability", "free", "busy", "meeting", "schedule", "event")
    )

    wants_email_draft = any(
        k in lower for k in ("draft", "email", "reply", "follow-up", "follow up", "write to")
    )
    wants_calendar_event = any(
        k in lower for k in ("meeting", "event", "schedule", "calendar", "invite", "book")
    )

    # Derive a concise default Gmail query when none was explicitly provided.
    gmail_query = (request.gmail_query or "").strip()
    if needs_gmail and not gmail_query:
        if "meeting" in lower:
            gmail_query = "meeting"
        elif "pending" in lower:
            gmail_query = "pending"
        else:
            gmail_query = ""

    return NormalizedIntent(
        request_text=cleaned_text,
        needs_sheets=needs_sheets,
        needs_gmail=needs_gmail,
        needs_calendar=needs_calendar,
        wants_email_draft=wants_email_draft,
        wants_calendar_event=wants_calendar_event,
        spreadsheet_id=sheet_id,
        sheet_range=sheet_range,
        gmail_query=gmail_query,
        calendar_time_min=time_min,
        calendar_time_max=time_max,
        timezone=tz,
        safety_warnings=warnings,
    )
