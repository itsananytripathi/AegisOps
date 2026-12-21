"""Secure action dispatcher: the ONLY module permitted to invoke write-capable MCP tools.

Enforces:
- Server-side approval claim & SHA-256 verification before every write.
- Action-specific mapping:
  - `save_gmail_draft` -> `draft_gmail_message` with hardcoded `action="create"` (never send!).
  - `create_calendar_event` -> `manage_event` with hardcoded `action="create"` (no update/delete).
- No blind retries on ambiguous network timeouts (`ambiguous_timeout`).
"""

from __future__ import annotations

import logging
import re
from typing import Any

from sqlalchemy.orm import Session

from aegisops.approval.models import ActionProposal, validate_and_normalize_parameters
from aegisops.approval.service import ApprovalService
from aegisops.connect.allowlist import ToolNotAllowedError
from aegisops.connect.workspace_mcp import (
    AmbiguousExecutionError,
    WorkspaceMCPError,
    WorkspaceToolClient,
)
from aegisops.quality.metrics import metrics

logger = logging.getLogger(__name__)

_DRAFT_ID_RE = re.compile(r"Draft ID:\s*(\S+)")
_EVENT_ID_RE = re.compile(r"Event ID:\s*(\S+)")
_EVENT_EID_URL_RE = re.compile(r"calendar/event\?[^\s]*\beid=([A-Za-z0-9_\-=]+)")


def _extract_resource_id(result: Any) -> str | None:
    if isinstance(result, dict):
        for key in ("id", "draft_id", "event_id", "resource_id"):
            val = result.get(key)
            if val:
                return str(val)
    if isinstance(result, str):
        for pattern in (_DRAFT_ID_RE, _EVENT_ID_RE, _EVENT_EID_URL_RE):
            m = pattern.search(result)
            if m:
                return m.group(1)
    return None


def _build_mcp_invocation(proposal: ActionProposal) -> tuple[str, dict[str, Any]]:
    """Translate a verified ActionProposal into its exact allowlisted MCP tool call."""
    params = validate_and_normalize_parameters(proposal.action_type, proposal.parameters)
    user_email = proposal.google_account_email

    if proposal.action_type == "save_gmail_draft":
        args: dict[str, Any] = {
            "user_google_email": user_email,
            "action": "create",  # Hardcoded: never update/delete/send
            "to": params["to"],
            "subject": params["subject"],
            "body": params["body"],
            "body_format": params.get("body_format", "plain"),
        }
        if params.get("cc"):
            args["cc"] = params["cc"]
        if params.get("bcc"):
            args["bcc"] = params["bcc"]
        if params.get("thread_id"):
            args["thread_id"] = params["thread_id"]
        return "draft_gmail_message", args

    if proposal.action_type == "create_calendar_event":
        args = {
            "user_google_email": user_email,
            "action": "create",  # Hardcoded: never update/delete/move/rsvp
            "summary": params["summary"],
            "start_time": params["start_time"],
            "end_time": params["end_time"],
            "timezone": params.get("timezone", "UTC"),
            "calendar_id": params.get("calendar_id", "primary"),
        }
        if params.get("description"):
            args["description"] = params["description"]
        if params.get("location"):
            args["location"] = params["location"]
        if params.get("attendees"):
            args["attendees"] = params["attendees"]
        return "manage_event", args

    raise ToolNotAllowedError(f"Unsupported proposal action_type: {proposal.action_type}")


class ActionDispatcher:
    """Dispatches individually approved actions through the Workspace MCP boundary."""

    def __init__(
        self,
        mcp_client: WorkspaceToolClient,
        approval_service: ApprovalService,
    ) -> None:
        self._mcp_client = mcp_client
        self._approvals = approval_service

    async def execute_approved_action(
        self,
        db: Session,
        *,
        action_id: str,
        actor_user_id: str,
        actor_google_account_email: str | None = None,
        expected_parameters_sha256: str | None = None,
    ) -> ActionProposal:
        """Verify ownership/account/approval/hash/idempotency, claim atomically, execute once."""
        proposal = self._approvals.claim_for_execution(
            db,
            action_id=action_id,
            actor_user_id=actor_user_id,
            actor_google_account_email=actor_google_account_email,
            expected_parameters_sha256=expected_parameters_sha256,
        )

        try:
            tool_name, args = _build_mcp_invocation(proposal)
            with metrics.timer(f"act.{proposal.action_type}.ms"):
                raw_result = await self._mcp_client.call_tool(
                    tool_name,
                    args,
                    allow_writes=True,
                    actor_user_id=actor_user_id,
                    actor_google_email=proposal.google_account_email,
                )
            resource_id = _extract_resource_id(raw_result)
            result_dict = raw_result if isinstance(raw_result, dict) else {"raw": str(raw_result)}
            metrics.inc(f"act.{proposal.action_type}.succeeded")
            return self._approvals.record_execution_outcome(
                db,
                action_id=proposal.action_id,
                execution_status="succeeded",
                execution_result=result_dict,
                external_resource_id=resource_id,
            )
        except AmbiguousExecutionError as exc:
            logger.error(
                "Ambiguous timeout executing action_id=%s; manual inspection required",
                proposal.action_id,
            )
            metrics.inc(f"act.{proposal.action_type}.ambiguous_timeout")
            return self._approvals.record_execution_outcome(
                db,
                action_id=proposal.action_id,
                execution_status="ambiguous_timeout",
                error_message=str(exc),
            )
        except (WorkspaceMCPError, ToolNotAllowedError, ValueError) as exc:
            metrics.inc(f"act.{proposal.action_type}.failed")
            return self._approvals.record_execution_outcome(
                db,
                action_id=proposal.action_id,
                execution_status="failed",
                error_message=str(exc),
            )
        except Exception as exc:
            logger.exception("Unexpected error executing action_id=%s", proposal.action_id)
            metrics.inc(f"act.{proposal.action_type}.failed")
            return self._approvals.record_execution_outcome(
                db,
                action_id=proposal.action_id,
                execution_status="failed",
                error_message=f"Execution error: {type(exc).__name__}",
            )
