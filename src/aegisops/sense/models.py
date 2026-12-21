"""Typed request and normalized intent models.

User identity is ALWAYS populated from verified server authentication context,
never from client-supplied JSON body fields.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class IdentityContext(BaseModel):
    """Server-verified identity bound to every workflow invocation."""

    model_config = ConfigDict(frozen=True)

    user_id: str
    email: str
    google_account_email: str
    timezone: str = "UTC"


class UserRequest(BaseModel):
    """Client request payload (forbids spoofing user_id/email via extra fields)."""

    model_config = ConfigDict(extra="ignore")

    request_text: str = Field(min_length=1, max_length=8_000)
    conversation_id: str = Field(min_length=1, max_length=128)
    spreadsheet_id: str | None = Field(default=None, max_length=256)
    sheet_range: str | None = Field(default="A1:Z50", max_length=128)
    gmail_query: str | None = Field(default=None, max_length=256)
    calendar_time_min: str | None = Field(default=None, max_length=64)
    calendar_time_max: str | None = Field(default=None, max_length=64)
    timezone: str | None = Field(default=None, max_length=64)


class NormalizedIntent(BaseModel):
    """Validated, normalized intent passed from Sense to See and Think."""

    request_text: str
    needs_sheets: bool = False
    needs_gmail: bool = False
    needs_calendar: bool = False
    wants_email_draft: bool = False
    wants_calendar_event: bool = False
    spreadsheet_id: str | None = None
    sheet_range: str = "A1:Z50"
    gmail_query: str = ""
    calendar_time_min: str
    calendar_time_max: str
    timezone: str = "UTC"
    safety_warnings: list[str] = Field(default_factory=list)
