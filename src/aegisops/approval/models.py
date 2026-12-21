"""Strict action proposal, parameter, and approval data contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

ActionType = Literal["save_gmail_draft", "create_calendar_event"]
ApprovalDecision = Literal["approve", "edit", "reject"]
ApprovalStatus = Literal["pending", "approved", "superseded", "rejected", "expired"]
ExecutionStatus = Literal["not_started", "executing", "succeeded", "failed", "ambiguous_timeout"]


class GmailDraftParams(BaseModel):
    """Exact allowlisted parameters for creating a Gmail draft (sending forbidden)."""

    model_config = ConfigDict(extra="forbid")

    to: EmailStr
    subject: str = Field(min_length=1, max_length=250)
    body: str = Field(min_length=1, max_length=20_000)
    body_format: Literal["plain", "html"] = "plain"
    cc: EmailStr | None = None
    bcc: EmailStr | None = None
    thread_id: str | None = Field(default=None, max_length=128)


class CalendarEventParams(BaseModel):
    """Exact allowlisted parameters for creating a Calendar event (update/delete forbidden)."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=250)
    start_time: str = Field(min_length=10, max_length=64)
    end_time: str = Field(min_length=10, max_length=64)
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    calendar_id: str = Field(default="primary", min_length=1, max_length=128)
    description: str = Field(default="", max_length=8_000)
    location: str = Field(default="", max_length=500)
    attendees: list[EmailStr] = Field(default_factory=list, max_length=50)

    @field_validator("timezone")
    @classmethod
    def _validate_tz(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(f"Unknown IANA timezone: {value}") from exc
        return value

    @model_validator(mode="after")
    def _validate_interval(self) -> CalendarEventParams:
        start_dt = _parse_rfc3339(self.start_time)
        end_dt = _parse_rfc3339(self.end_time)
        if end_dt <= start_dt:
            raise ValueError("Calendar event end_time must be strictly after start_time")
        return self


def _parse_rfc3339(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must include timezone offset or 'Z': {value}")
    return dt


def validate_and_normalize_parameters(
    action_type: ActionType, raw_parameters: dict[str, Any]
) -> dict[str, Any]:
    """Validate action parameters strictly and return canonical JSON-ready dict."""
    if action_type == "save_gmail_draft":
        model = GmailDraftParams.model_validate(raw_parameters)
        return model.model_dump(mode="json", exclude_none=True)
    if action_type == "create_calendar_event":
        model = CalendarEventParams.model_validate(raw_parameters)
        data = model.model_dump(mode="json", exclude_none=True)
        # Canonicalize attendee ordering & lower-casing for deterministic hashing
        if "attendees" in data:
            data["attendees"] = sorted({str(a).lower() for a in data["attendees"]})
        return data
    raise ValueError(f"Unsupported action_type: {action_type}")


class ActionProposal(BaseModel):
    """Server-authoritative proposal record returned to API/UI clients."""

    action_id: str
    workflow_id: str
    user_id: str
    google_account_email: str
    action_type: ActionType
    parameters: dict[str, Any]
    parameters_sha256: str
    version: int = 1
    parent_action_id: str | None = None
    created_at: datetime
    expires_at: datetime
    approval_status: ApprovalStatus = "pending"
    approval_decision: ApprovalDecision | None = None
    decided_by: str | None = None
    decided_at: datetime | None = None
    idempotency_key: str
    execution_status: ExecutionStatus = "not_started"
    execution_result: dict[str, Any] | None = None
    external_resource_id: str | None = None
    error_message: str | None = None
    correlation_id: str
    executed_at: datetime | None = None


class ApprovalRequest(BaseModel):
    """Human decision payload for a single specific proposal."""

    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecision
    edited_parameters: dict[str, Any] | None = None
    expected_parameters_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    execute_on_approve: bool = False
