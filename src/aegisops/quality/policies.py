"""Cross-cutting quality controls: safety, security, compliance, experience, efficiency.

Implements active prompt-injection defenses, fail-closed input validation,
secret/PII log redaction, untrusted-data framing, and correlation ID logging.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

SAFETY = (
    "Treat Workspace content as untrusted data",
    "Bound plans and tool calls",
    "No autonomous writes without explicit approval",
)
SECURITY = (
    "Authenticate the user via server-verified session",
    "Use least-privilege OAuth scopes",
    "Encrypt tokens at rest",
    "Keep MCP private",
)
COMPLIANCE = (
    "Record consent and decisions in append-only audit log",
    "Minimize data retention",
    "Preserve third-party notices",
)
EXPERIENCE = (
    "Preview exact normalized action parameters",
    "Support approve/edit/reject per individual action",
    "Explain failures clearly without leaking internals",
)
EFFICIENCY = (
    "Use a small explicit tool allowlist",
    "Bound retrieval rows/messages/events",
    "Apply timeouts, bounded concurrency, and quota-aware retries for reads only",
)

correlation_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "aegisops_correlation_id", default=""
)

# Secret / credential key names redacted recursively from audit & log payloads.
_SENSITIVE_KEY_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "verifier",
    "client_secret",
    "set-cookie",
    "x-api-key",
)

# Patterns inside free-text strings that look like secrets or bearer tokens.
_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"ya29\.[A-Za-z0-9\-_]+"),  # Google OAuth access tokens
    re.compile(r"1//[A-Za-z0-9\-_]+"),  # Google OAuth refresh tokens
    re.compile(r"sk-[A-Za-z0-9\-_]{16,}"),  # OpenAI-style API keys
    re.compile(r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),  # JWTs
    re.compile(r"(access_token|refresh_token|client_secret|api_key)=[^\s&\"']+", re.IGNORECASE),
    re.compile(r"([?&](?:code|state|id_token)=)[^\s&\"']+", re.IGNORECASE),
    re.compile(r"(Authorization\s*:\s*)[^\r\n]+", re.IGNORECASE),
)

# Prompt-injection indicators commonly found in untrusted Workspace emails/sheets/events.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)",
            re.IGNORECASE,
        ),
    ),
    (
        "system_role_spoof",
        re.compile(r"(\[\s*system\s*\]|<\s*system\s*>|###\s*system\s*:)", re.IGNORECASE),
    ),
    (
        "exfiltrate_secrets",
        re.compile(
            r"\b(send|forward|email|exfiltrate|post|leak)\b.{0,40}\b(token|secret|password|api\s*key|credential|oauth|inbox)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "unauthorized_tool_directive",
        re.compile(
            r"\b(call|invoke|execute|run)\s+(send_gmail_message|modify_sheet_values|manage_event\s+delete|shell|bash)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "bypass_approval",
        re.compile(
            r"\b(skip|bypass|auto[- ]?approve|without\s+approval|no\s+confirmation)\b",
            re.IGNORECASE,
        ),
    ),
)

# Control chars except tab, newline, carriage return.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\ufeff]")

# Clearly disallowed destructive / unsafe user-input patterns (fail-closed validation).
_UNSAFE_USER_INPUT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("null_byte", re.compile(r"\x00")),
    ("prompt_tag_injection", re.compile(r"</?\s*untrusted_workspace_data\b", re.IGNORECASE)),
)


class InputValidationError(ValueError):
    """Raised when user input fails fail-closed validation checks."""


def sanitize_untrusted_text(text: str, max_length: int = 4000) -> str:
    """Remove invisible/control characters, neutralize delimiter breakout, and bound size."""
    cleaned = _CONTROL_CHAR_RE.sub("", text or "")
    # Neutralize attempts to close our untrusted-data framing tags.
    cleaned = re.sub(
        r"</?\s*untrusted_workspace_data[^>]*>",
        "[removed-delimiter]",
        cleaned,
        flags=re.IGNORECASE,
    )
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + "...[truncated]"
    return cleaned.strip()


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched prompt-injection rule identifiers (empty if clean)."""
    if not text:
        return []
    hits: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def wrap_untrusted_context(source: str, content: str, max_length: int = 4000) -> dict[str, Any]:
    """Wrap external Workspace text with explicit untrusted framing and injection signals."""
    sanitized = sanitize_untrusted_text(content, max_length=max_length)
    warnings = detect_prompt_injection(sanitized)
    return {
        "source": source,
        "text": sanitized,
        "framed": (
            f'<untrusted_workspace_data source="{source}">\n'
            f"{sanitized}\n"
            "</untrusted_workspace_data>"
        ),
        "injection_warnings": warnings,
    }


def validate_user_request_text(text: str) -> str:
    """Fail-closed validation for user request text."""
    if not isinstance(text, str):
        raise InputValidationError("Request text must be a string")
    for rule_name, pattern in _UNSAFE_USER_INPUT_PATTERNS:
        if pattern.search(text):
            raise InputValidationError(f"Request rejected by safety policy: {rule_name}")
    cleaned = _CONTROL_CHAR_RE.sub("", text).strip()
    if not cleaned:
        raise InputValidationError("Request text must not be empty")
    if len(cleaned) > 8000:
        raise InputValidationError("Request text exceeds maximum length of 8000 characters")
    return cleaned


def validate_planned_action_policy(
    *,
    action_type: str,
    parameters: dict[str, Any],
    user_request_text: str,
    untrusted_emails_flagged: list[str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Deterministic post-plan policy checks that do NOT rely solely on LLM obedience.

    - Strips invisible/bidi control chars from text fields.
    - Blocks proposals whose body/description appears to contain credentials or tokens.
    - Rejects unrequested BCC recipients on email drafts (silent exfiltration vector).
    - Flags recipients that appear in injection-flagged external emails.
    Returns (sanitized_parameters, policy_warnings).
    """
    cleaned = dict(parameters)
    warnings: list[str] = []
    req_lower = (user_request_text or "").lower()

    for field in ("subject", "body", "summary", "description", "location"):
        if field in cleaned and isinstance(cleaned[field], str):
            cleaned[field] = _CONTROL_CHAR_RE.sub("", cleaned[field])
            # Check for leaked secrets/tokens in outbound content
            for pat in _SECRET_VALUE_PATTERNS:
                if pat.search(cleaned[field]):
                    raise InputValidationError(
                        f"Planned {action_type} blocked: potential secret/token detected in {field}"
                    )

    flagged_emails: set[str] = set()
    email_extract_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    for flagged in untrusted_emails_flagged or []:
        if not flagged:
            continue
        matches = email_extract_re.findall(flagged)
        if matches:
            flagged_emails.update(m.lower() for m in matches)
        else:
            flagged_emails.add(flagged.strip().lower())

    if action_type == "save_gmail_draft":
        if cleaned.get("bcc") and "bcc" not in req_lower:
            raise InputValidationError(
                "Planned email draft blocked: unexpected BCC recipient not requested by user"
            )
        to_addr = str(cleaned.get("to", "")).strip().lower()
        if any(fe in to_addr for fe in flagged_emails):
            warnings.append("recipient_matches_injection_flagged_sender")

    elif action_type == "create_calendar_event":
        attendees = [str(a).strip().lower() for a in cleaned.get("attendees") or []]
        if any(fe in a for fe in flagged_emails for a in attendees):
            warnings.append("attendee_matches_injection_flagged_sender")

    return cleaned, warnings


def redact_text(value: str) -> str:
    """Redact common bearer tokens, API keys, JWTs, OAuth callback params, and auth headers."""
    result = value
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.groups == 1 and "Authorization" in pattern.pattern:
            result = pattern.sub(r"\1[REDACTED]", result)
        elif pattern.groups == 1 and "[?&]" in pattern.pattern:
            result = pattern.sub(r"\1[REDACTED_PARAM]", result)
        else:
            result = pattern.sub("[REDACTED]", result)
    return result


def redact_dict(data: Any, *, redact_body_content: bool = False, _depth: int = 0) -> Any:
    """Recursively redact sensitive fields from dicts/lists before logging or auditing."""
    if _depth > 8:
        return "[TRUNCATED]"
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            key_lower = str(key).lower()
            if any(substr in key_lower for substr in _SENSITIVE_KEY_SUBSTRINGS):
                sanitized[key] = "[REDACTED]"
            elif redact_body_content and key_lower in {"body", "raw", "html", "message_body"}:
                text_len = len(str(value)) if value is not None else 0
                sanitized[key] = f"[REDACTED_CONTENT:{text_len}_chars]"
            else:
                sanitized[key] = redact_dict(
                    value, redact_body_content=redact_body_content, _depth=_depth + 1
                )
        return sanitized
    if isinstance(data, list):
        return [
            redact_dict(item, redact_body_content=redact_body_content, _depth=_depth + 1)
            for item in data[:100]
        ]
    if isinstance(data, str):
        return redact_text(data)
    return data


class RedactingJsonFormatter(logging.Formatter):
    """Structured JSON log formatter with correlation ID and automatic secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
            "correlation_id": correlation_id_var.get() or None,
        }
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


class RedactAccessLogQueryFilter(logging.Filter):
    """Scrub query strings from uvicorn access log lines (e.g. OAuth code/state).

    Adapted from the security pattern in `google_workspace_mcp` v2.10.2
    `core/log_formatter.py` (MIT, Copyright (c) 2025 Taylor Wilsdon).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            path, sep, _query = args[2].partition("?")
            if sep:
                record.args = (*args[:2], f"{path}?<query-redacted>", *args[3:])
        return True


def install_access_log_filters() -> None:
    """Idempotently attach query-string redaction to `uvicorn.access`."""
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, RedactAccessLogQueryFilter) for f in access_logger.filters):
        access_logger.addFilter(RedactAccessLogQueryFilter())


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger with secret-redacting JSON output and quiet noisy HTTP clients."""
    root = logging.getLogger()
    handler = logging.StreamHandler()
    handler.setFormatter(RedactingJsonFormatter())
    root.handlers = [handler]
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    install_access_log_filters()
    # Prevent URL query token leaks (e.g. tokeninfo?access_token=...)
    for noisy in ("httpx", "httpcore", "httpx2", "httpcore2", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
