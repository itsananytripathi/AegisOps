"""See layer: bounded, parallel, read-only retrieval across Sheets, Gmail, and Calendar."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any

from aegisops.connect.workspace_mcp import ReadOnlyToolGuard
from aegisops.quality.policies import redact_text, sanitize_untrusted_text, wrap_untrusted_context
from aegisops.see.context import WorkspaceContext
from aegisops.sense.models import IdentityContext, NormalizedIntent

logger = logging.getLogger(__name__)

_GMAIL_SEARCH_BLOCK_RE = re.compile(r"(?m)^[ \t]*\d+\.[ \t]+Message ID:[ \t]*(\S+)[ \t]*$")
_EVENT_LINE_RE = re.compile(
    r'^-\s+"(?P<summary>.*?)"\s+\(Starts:\s*(?P<start>[^,]+),\s*Ends:\s*(?P<end>[^)]+)\)'
    r"(?:.*?\bID:\s*(?P<id>\S+))?"
)
_FREEBUSY_PERIOD_RE = re.compile(r"^\s*-\s+(\S+)\s+to\s+(\S+)\s*$")


def parse_sheet_tsv(raw_values: Any, max_rows: int = 50) -> list[dict[str, Any]]:
    """Parse `google_workspace_mcp` `read_sheet_values` output into row dicts."""
    if isinstance(raw_values, list):
        if not raw_values:
            return []
        if isinstance(raw_values[0], dict):
            return [dict(row) for row in raw_values[:max_rows]]
        headers = [sanitize_untrusted_text(str(h), max_length=128) for h in raw_values[0]]
        rows: list[dict[str, Any]] = []
        for idx, line in enumerate(raw_values[1 : max_rows + 1], start=2):
            row_dict = {"_row": idx}
            for col_idx, header in enumerate(headers):
                key = header or f"col_{col_idx}"
                val = str(line[col_idx]) if col_idx < len(line) else ""
                row_dict[key] = sanitize_untrusted_text(val, max_length=500)
            rows.append(row_dict)
        return rows

    if not isinstance(raw_values, str) or not raw_values.strip():
        return []

    stripped = raw_values.strip()
    lowered = stripped.lower()
    if lowered.startswith(("no data found", "no displayed values found")):
        return []

    lines = [line for line in raw_values.splitlines() if line.strip()]
    if not lines:
        return []

    # Strip upstream `google_workspace_mcp` v2.10.2 preamble lines:
    #   "Successfully read N rows from range '...' in spreadsheet ... for ...:"
    #   "Each line: sheet row number, then tab-separated cells from column A."
    upstream_row_prefix = False
    data_start = 0
    for idx, line in enumerate(lines):
        ll = line.strip().lower()
        if ll.startswith("successfully read "):
            data_start = idx + 1
            continue
        if ll.startswith("each line:"):
            upstream_row_prefix = True
            data_start = idx + 1
            continue
        break
    lines = lines[data_start:]
    if not lines:
        return []

    # Stop before trailing upstream metadata sections (hyperlinks/notes/formulas/validation)
    data_lines: list[str] = []
    for line in lines:
        if upstream_row_prefix and "\t" not in line and not line.strip()[:1].isdigit():
            break
        data_lines.append(line)
    if not data_lines:
        return []

    header_parts = data_lines[0].split("\t")
    has_row_prefix = upstream_row_prefix or header_parts[0].strip().lower() in {
        "row",
        "row_number",
        "#",
    }
    headers = [
        sanitize_untrusted_text(h, max_length=128)
        for h in (header_parts[1:] if has_row_prefix else header_parts)
    ]

    parsed_rows: list[dict[str, Any]] = []
    for line_idx, line in enumerate(data_lines[1 : max_rows + 1], start=2):
        parts = line.split("\t")
        if has_row_prefix:
            row_num = parts[0].strip() if parts else str(line_idx)
            cells = parts[1:]
        else:
            row_num = str(line_idx)
            cells = parts
        row_obj: dict[str, Any] = {"_row": row_num}
        for col_idx, header in enumerate(headers):
            key = header or f"col_{col_idx}"
            val = cells[col_idx] if col_idx < len(cells) else ""
            row_obj[key] = sanitize_untrusted_text(val, max_length=500)
        # Preserve trailing cells beyond header count if header row had blank trailing columns
        if len(cells) > len(headers):
            for col_idx in range(len(headers), len(cells)):
                row_obj[f"col_{col_idx}"] = sanitize_untrusted_text(cells[col_idx], max_length=500)
        parsed_rows.append(row_obj)
    return parsed_rows


def parse_gmail_search_text(text: str, max_messages: int = 10) -> list[dict[str, str]]:
    """Parse `google_workspace_mcp` v2.10.2 `search_gmail_messages` plain-text output."""
    if not isinstance(text, str) or not text.strip():
        return []
    if text.strip().lower().startswith("no messages found"):
        return []

    matches = list(_GMAIL_SEARCH_BLOCK_RE.finditer(text))
    if not matches:
        return []

    parsed: list[dict[str, str]] = []
    for idx, match in enumerate(matches[:max_messages]):
        msg_id = match.group(1).strip()
        if not msg_id or msg_id == "unknown":
            continue
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        block = text[start:end]
        item: dict[str, str] = {"id": msg_id}
        for line in block.splitlines():
            s = line.strip()
            if not s:
                continue
            if s.startswith(("💡", "•")):
                break
            if s.startswith("Subject:"):
                item["subject"] = s.partition(":")[2].strip()
            elif s.startswith("From:"):
                item["from"] = s.partition(":")[2].strip()
            elif s.startswith("Date:"):
                item["date"] = s.partition(":")[2].strip()
            elif s.startswith("Snippet:"):
                item["snippet"] = s.partition(":")[2].strip()
            elif s.startswith("Thread ID:"):
                item["thread_id"] = s.partition(":")[2].strip()
        parsed.append(item)
    return parsed


def parse_gmail_batch_text(text: str, max_messages: int = 10) -> list[dict[str, Any]]:
    """Parse `google_workspace_mcp` v2.10.2 `get_gmail_messages_content_batch` text output."""
    if not isinstance(text, str) or not text.strip():
        return []
    body = re.sub(r"^Retrieved\s+\d+\s+messages?:\s*", "", text.strip(), count=1)
    blocks = re.split(r"\n---\n\n(?=Message ID:|⚠️\s*Message )", body)
    parsed: list[dict[str, Any]] = []
    for block in blocks[:max_messages]:
        b = block.strip()
        if not b or b.startswith("⚠️"):
            continue
        header_part, sep, body_part = b.partition("\n--- BODY ---")
        if not sep:
            header_part, sep, body_part = b.partition("\n--- RAW MIME ---")
        if sep:
            body_part = body_part.split("\n--- ATTACHMENTS ---", 1)[0].strip()
        msg: dict[str, Any] = {"body": body_part}
        for line in header_part.splitlines():
            s = line.strip()
            if s.startswith("Message ID:"):
                msg["id"] = s.partition(":")[2].strip()
            elif s.startswith("Thread ID:"):
                msg["thread_id"] = s.partition(":")[2].strip()
            elif s.startswith("Subject:"):
                msg["subject"] = s.partition(":")[2].strip()
            elif s.startswith("From:"):
                msg["from"] = s.partition(":")[2].strip()
            elif s.startswith("Date:"):
                msg["date"] = s.partition(":")[2].strip()
        if msg.get("id"):
            parsed.append(msg)
    return parsed


def parse_calendar_events_text(text: str, max_events: int = 25) -> list[dict[str, Any]]:
    """Parse `google_workspace_mcp` v2.10.2 `get_events` plain-text output."""
    if not isinstance(text, str) or not text.strip():
        return []
    lowered = text.strip().lower()
    if lowered.startswith(("no events found", "no events on this page")):
        return []

    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = _EVENT_LINE_RE.match(line.strip())
        if not m:
            continue
        events.append(
            {
                "id": (m.group("id") or "").strip(),
                "summary": m.group("summary").strip(),
                "start": m.group("start").strip(),
                "end": m.group("end").strip(),
                "description": "",
            }
        )
        if len(events) >= max_events:
            break
    return events


def parse_freebusy_text(text: str) -> list[dict[str, str]]:
    """Parse `google_workspace_mcp` v2.10.2 `query_freebusy` plain-text output."""
    if not isinstance(text, str) or not text.strip():
        return []
    if text.strip().lower().startswith("no free/busy information found"):
        return []
    busy: list[dict[str, str]] = []
    for line in text.splitlines():
        m = _FREEBUSY_PERIOD_RE.match(line)
        if m:
            busy.append({"start": m.group(1), "end": m.group(2)})
    return busy


class WorkspaceContextRetriever:
    """Fetches minimal required context using ONLY a `ReadOnlyToolGuard` client."""

    def __init__(
        self,
        read_only_client: ReadOnlyToolGuard,
        *,
        max_sheet_rows: int = 50,
        max_gmail_messages: int = 10,
        max_calendar_events: int = 25,
    ) -> None:
        self._client = read_only_client
        self._max_sheet_rows = max_sheet_rows
        self._max_gmail_messages = max_gmail_messages
        self._max_calendar_events = max_calendar_events

    async def _fetch_sheets(
        self, intent: NormalizedIntent, identity: IdentityContext
    ) -> tuple[list[dict[str, Any]], list[str], float]:
        started = time.perf_counter()
        warnings: list[str] = []
        spreadsheet_id = intent.spreadsheet_id
        # `list_spreadsheets` is intentionally blocked to eliminate `drive.readonly`.
        # Spreadsheets are read strictly by explicit ID or URL.
        if not spreadsheet_id:
            return [], warnings, (time.perf_counter() - started) * 1000.0

        raw = await self._client.call_tool(
            "read_sheet_values",
            {
                "user_google_email": identity.google_account_email,
                "spreadsheet_id": spreadsheet_id,
                "range_name": intent.sheet_range,
            },
            actor_user_id=identity.user_id,
            actor_google_email=identity.google_account_email,
        )
        rows = parse_sheet_tsv(raw, max_rows=self._max_sheet_rows)
        for row in rows:
            joined = " ".join(str(v) for k, v in row.items() if k != "_row")
            wrapped = wrap_untrusted_context(
                f"sheet:{spreadsheet_id}:row_{row.get('_row')}", joined
            )
            for hit in wrapped["injection_warnings"]:
                warnings.append(f"sheet_row_{row.get('_row')}:{hit}")
        return rows, warnings, (time.perf_counter() - started) * 1000.0

    async def _fetch_gmail(
        self, intent: NormalizedIntent, identity: IdentityContext
    ) -> tuple[list[dict[str, Any]], list[str], float]:
        started = time.perf_counter()
        warnings: list[str] = []
        results = await self._client.call_tool(
            "search_gmail_messages",
            {
                "user_google_email": identity.google_account_email,
                "query": intent.gmail_query,
                "page_size": self._max_gmail_messages,
                "include_headers": True,
            },
            actor_user_id=identity.user_id,
            actor_google_email=identity.google_account_email,
        )
        summaries: list[dict[str, Any]] = []
        message_ids: list[str] = []
        search_headers: list[dict[str, str]] = []
        if isinstance(results, list):
            for item in results[: self._max_gmail_messages]:
                if isinstance(item, dict) and item.get("id"):
                    message_ids.append(str(item["id"]))
        elif isinstance(results, str):
            search_headers = parse_gmail_search_text(results, max_messages=self._max_gmail_messages)
            if search_headers:
                message_ids = [h["id"] for h in search_headers]
            elif not results.strip().lower().startswith("no messages found"):
                # Unrecognized text response — keep sanitized snippet rather than dropping context.
                wrapped = wrap_untrusted_context("gmail:search_text", results)
                summaries.append(
                    {
                        "id": "search_text",
                        "subject": "Search results",
                        "from": "",
                        "snippet": wrapped["text"],
                    }
                )
                warnings.extend(f"gmail_search:{h}" for h in wrapped["injection_warnings"])

        if message_ids:
            batch = await self._client.call_tool(
                "get_gmail_messages_content_batch",
                {
                    "user_google_email": identity.google_account_email,
                    "message_ids": message_ids,
                    "format": "full",
                    "body_format": "text",
                },
                actor_user_id=identity.user_id,
                actor_google_email=identity.google_account_email,
            )
            batch_msgs: list[dict[str, Any]] = []
            if isinstance(batch, list):
                batch_msgs = [m for m in batch if isinstance(m, dict)]
            elif isinstance(batch, str):
                batch_msgs = parse_gmail_batch_text(batch, max_messages=self._max_gmail_messages)

            if not batch_msgs and search_headers:
                batch_msgs = [dict(h) for h in search_headers]

            for msg in batch_msgs:
                subject_w = wrap_untrusted_context(
                    f"gmail:{msg.get('id')}:subject", str(msg.get("subject", ""))
                )
                body_w = wrap_untrusted_context(
                    f"gmail:{msg.get('id')}:body", str(msg.get("body", msg.get("snippet", "")))
                )
                summaries.append(
                    {
                        "id": str(msg.get("id", "")),
                        "thread_id": str(msg.get("thread_id", "")),
                        "from": sanitize_untrusted_text(str(msg.get("from", "")), max_length=256),
                        "subject": subject_w["text"],
                        "snippet": body_w["text"],
                        "date": sanitize_untrusted_text(str(msg.get("date", "")), max_length=64),
                        "untrusted": True,
                    }
                )
                for hit in subject_w["injection_warnings"] + body_w["injection_warnings"]:
                    warnings.append(f"gmail_{msg.get('id')}:{hit}")

        return summaries, warnings, (time.perf_counter() - started) * 1000.0

    async def _fetch_calendar(
        self, intent: NormalizedIntent, identity: IdentityContext
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], float]:
        started = time.perf_counter()
        warnings: list[str] = []

        events_task = self._client.call_tool(
            "get_events",
            {
                "user_google_email": identity.google_account_email,
                "calendar_id": "primary",
                "time_min": intent.calendar_time_min,
                "time_max": intent.calendar_time_max,
                "max_results": self._max_calendar_events,
                "single_events": True,
            },
            actor_user_id=identity.user_id,
            actor_google_email=identity.google_account_email,
        )
        freebusy_task = self._client.call_tool(
            "query_freebusy",
            {
                "user_google_email": identity.google_account_email,
                "time_min": intent.calendar_time_min,
                "time_max": intent.calendar_time_max,
                "calendar_ids": ["primary"],
            },
            actor_user_id=identity.user_id,
            actor_google_email=identity.google_account_email,
        )
        raw_events, raw_freebusy = await asyncio.gather(
            events_task, freebusy_task, return_exceptions=True
        )

        items: list[dict[str, Any]] = []
        event_dicts: list[dict[str, Any]] = []
        if isinstance(raw_events, list):
            event_dicts = [ev for ev in raw_events if isinstance(ev, dict)]
        elif isinstance(raw_events, str):
            event_dicts = parse_calendar_events_text(
                raw_events, max_events=self._max_calendar_events
            )
        elif isinstance(raw_events, Exception):
            raise raw_events

        for ev in event_dicts[: self._max_calendar_events]:
            summary_w = wrap_untrusted_context(
                f"calendar:{ev.get('id', 'ev')}:summary", str(ev.get("summary", ""))
            )
            desc_w = wrap_untrusted_context(
                f"calendar:{ev.get('id', 'ev')}:description", str(ev.get("description", ""))
            )
            items.append(
                {
                    "id": str(ev.get("id", "")),
                    "summary": summary_w["text"],
                    "start": ev.get("start"),
                    "end": ev.get("end"),
                    "description": desc_w["text"],
                    "untrusted": True,
                }
            )
            for hit in summary_w["injection_warnings"] + desc_w["injection_warnings"]:
                warnings.append(f"calendar_{ev.get('id', 'ev')}:{hit}")

        busy: list[dict[str, Any]] = []
        if isinstance(raw_freebusy, dict):
            busy_list = raw_freebusy.get("busy", [])
            if isinstance(busy_list, list):
                busy = [b for b in busy_list if isinstance(b, dict)]
        elif isinstance(raw_freebusy, str):
            busy = parse_freebusy_text(raw_freebusy)
        elif isinstance(raw_freebusy, Exception):
            raise raw_freebusy

        return items, busy, warnings, (time.perf_counter() - started) * 1000.0

    async def retrieve(
        self,
        intent: NormalizedIntent,
        identity: IdentityContext,
    ) -> WorkspaceContext:
        """Fetch Sheets, Gmail, and Calendar context concurrently with bounded limits."""
        ctx = WorkspaceContext()
        tasks: list[tuple[str, Any]] = []

        if intent.needs_sheets:
            tasks.append(("sheets", self._fetch_sheets(intent, identity)))
        if intent.needs_gmail:
            tasks.append(("gmail", self._fetch_gmail(intent, identity)))
        if intent.needs_calendar:
            tasks.append(("calendar", self._fetch_calendar(intent, identity)))

        if not tasks:
            return ctx

        results = await asyncio.gather(*(t[1] for t in tasks), return_exceptions=True)

        for (source, _), res in zip(tasks, results, strict=True):
            if isinstance(res, Exception):
                safe_detail = redact_text(str(res))[:240]
                err_msg = f"{source}_retrieval_failed: {type(res).__name__}: {safe_detail}"
                logger.warning("Context retrieval error for %s: %s", source, type(res).__name__)
                ctx.retrieval_errors.append(err_msg)
                continue
            if source == "sheets":
                rows, warns, ms = res
                ctx.sheet_rows = rows
                ctx.untrusted_warnings.extend(warns)
                ctx.latency_ms["sheets"] = round(ms, 2)
            elif source == "gmail":
                emails, warns, ms = res
                ctx.email_summaries = emails
                ctx.untrusted_warnings.extend(warns)
                ctx.latency_ms["gmail"] = round(ms, 2)
            elif source == "calendar":
                events, busy, warns, ms = res
                ctx.calendar_items = events
                ctx.busy_slots = busy
                ctx.untrusted_warnings.extend(warns)
                ctx.latency_ms["calendar"] = round(ms, 2)

        return ctx
