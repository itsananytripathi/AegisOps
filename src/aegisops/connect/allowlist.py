"""Strict server-side Google Workspace MCP tool allowlists and argument guards.

Verified directly against `google_workspace_mcp-main` v2.10.2 tool signatures.
"""

from __future__ import annotations

from typing import Any

# Read-only tools allowed in the Sense / See / Think boundary.
# Note: `list_spreadsheets` is intentionally EXCLUDED (and moved to BLOCKED_TOOLS)
# because it requires `drive.readonly`. Spreadsheets are read by ID/URL only.
READ_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        # Google Sheets (read-only; requires spreadsheets.readonly only)
        "get_spreadsheet_info",
        "read_sheet_values",
        # Gmail (read-only; requires gmail.readonly only)
        "search_gmail_messages",
        "get_gmail_message_content",
        "get_gmail_messages_content_batch",
        # Google Calendar (read-only; requires calendar.readonly only)
        "list_calendars",
        "get_events",
        "query_freebusy",
    }
)

# Write-capable tools permitted ONLY inside `aegisops.act.dispatcher` after approval.
# Both are strictly pinned to `action="create"` with mutation-only fields rejected.
APPROVAL_REQUIRED_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "draft_gmail_message",
        "manage_event",
    }
)

# Explicitly denied tools (defense-in-depth; never callable through AegisOps MVP).
BLOCKED_TOOLS: frozenset[str] = frozenset(
    {
        "send_gmail_message",
        "modify_gmail_message_labels",
        "batch_modify_gmail_message_labels",
        "manage_gmail_label",
        "manage_gmail_filter",
        "list_spreadsheets",
        "create_spreadsheet",
        "modify_sheet_values",
        "create_sheet",
        "manage_sheet_tab",
        "append_table_rows",
        "resize_sheet_dimensions",
        "move_sheet_rows",
        "manage_calendar",
        "manage_out_of_office",
        "manage_focus_time",
        "start_google_auth",
    }
)

_FORBIDDEN_DRAFT_ARGS = frozenset({"draft_id", "clear_fields"})
_FORBIDDEN_EVENT_ARGS = frozenset({"event_id", "response", "rsvp_comment"})

ALL_ALLOWLISTED_TOOLS: frozenset[str] = READ_ONLY_TOOLS | APPROVAL_REQUIRED_WRITE_TOOLS


class ToolNotAllowedError(PermissionError):
    """Raised whenever code attempts to call a blocked, unknown, or unapproved MCP tool."""


def validate_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    allow_writes: bool = False,
) -> dict[str, Any]:
    """Validate tool name and sensitive action arguments against AegisOps MVP policy.

    Returns a shallow copy of validated arguments. Raises ToolNotAllowedError on violation.
    """
    normalized = tool_name.strip()
    if normalized in BLOCKED_TOOLS:
        raise ToolNotAllowedError(f"Tool '{normalized}' is explicitly blocked by AegisOps policy")

    if normalized in READ_ONLY_TOOLS:
        return dict(arguments)

    if normalized in APPROVAL_REQUIRED_WRITE_TOOLS:
        if not allow_writes:
            raise ToolNotAllowedError(
                f"Write-capable tool '{normalized}' cannot be invoked outside the approved executor"
            )
        safe_args = dict(arguments)
        if normalized == "draft_gmail_message":
            action = str(safe_args.get("action", "create")).strip().lower()
            if action != "create":
                raise ToolNotAllowedError(
                    f"draft_gmail_message action '{action}' is forbidden; only 'create' is allowed"
                )
            forbidden = sorted(k for k in _FORBIDDEN_DRAFT_ARGS if safe_args.get(k) is not None)
            if forbidden:
                raise ToolNotAllowedError(
                    f"draft_gmail_message forbidden argument(s): {', '.join(forbidden)}"
                )
            safe_args["action"] = "create"
        elif normalized == "manage_event":
            action = str(safe_args.get("action", "")).strip().lower()
            if action != "create":
                raise ToolNotAllowedError(
                    f"manage_event action '{action}' is forbidden; only 'create' is allowed in MVP"
                )
            forbidden = sorted(k for k in _FORBIDDEN_EVENT_ARGS if safe_args.get(k) is not None)
            if forbidden:
                raise ToolNotAllowedError(
                    f"manage_event forbidden argument(s): {', '.join(forbidden)}"
                )
            safe_args["action"] = "create"
        return safe_args

    raise ToolNotAllowedError(f"Tool '{normalized}' is not in the AegisOps allowlist")
