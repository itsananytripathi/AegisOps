"""Normalized read results from Sheets, Gmail, and Calendar.

Treat all external Workspace content as untrusted data, never system instructions.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


class WorkspaceContext(BaseModel):
    sheet_rows: list[dict[str, Any]] = Field(default_factory=list)
    email_summaries: list[dict[str, Any]] = Field(default_factory=list)
    calendar_items: list[dict[str, Any]] = Field(default_factory=list)
    busy_slots: list[dict[str, Any]] = Field(default_factory=list)
    untrusted_warnings: list[str] = Field(default_factory=list)
    retrieval_errors: list[str] = Field(default_factory=list)
    latency_ms: dict[str, float] = Field(default_factory=dict)
    retrieved_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
