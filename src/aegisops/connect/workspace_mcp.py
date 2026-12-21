"""AegisOps MCP client boundary.

Isolates MCP SDK details behind a small, testable Protocol.
Provides:
- `StreamableHTTPWorkspaceMCPClient`: real Streamable HTTP client using FastMCP Client
  with auth headers, timeouts, bounded concurrency, and jittered retries for read-only calls.
- `ReadOnlyToolGuard`: structural wrapper passed to See/Think layers so the planner
  cannot invoke write-capable tools.
- `MockWorkspaceMCPClient`: controlled in-memory implementation for repeatable local dev/tests.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from aegisops.auth.gateway import GatewayIdentitySigner, GatewayIdentityVerifier
from aegisops.config import Settings
from aegisops.connect.allowlist import (
    READ_ONLY_TOOLS,
    ToolNotAllowedError,
    validate_tool_call,
)
from aegisops.quality.metrics import metrics
from aegisops.quality.policies import redact_text

AccessTokenProvider = Callable[[str], Awaitable[str]]

# Server-side toolset header honored by `google_workspace_mcp` v2.10.2
# `ToolsetHeaderMiddleware` (`X-MCP-Tools`).
MCP_TOOLS_HEADER = "X-MCP-Tools"
READ_ONLY_TOOLS_HEADER = ",".join(sorted(READ_ONLY_TOOLS))

logger = logging.getLogger(__name__)


class WorkspaceMCPError(RuntimeError):
    """Base error for Workspace MCP connectivity and protocol failures."""


class AmbiguousExecutionError(WorkspaceMCPError):
    """Raised when a write-capable MCP call times out ambiguously.

    Callers MUST NOT blindly retry writes after this error because the remote
    side may have already persisted the draft or calendar event.
    """


class WorkspaceToolClient(Protocol):
    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        allow_writes: bool = False,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> Any:
        """Call an allowlisted Workspace MCP tool."""
        ...

    async def list_tools(
        self,
        *,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> list[str]:
        """Discover available tools reported by the MCP server."""
        ...

    async def health_check(self) -> bool:
        """Check connectivity to the Workspace MCP server."""
        ...


class ReadOnlyToolGuard:
    """Defense-in-depth wrapper that physically blocks write-capable tools."""

    def __init__(self, inner: WorkspaceToolClient) -> None:
        self._inner = inner

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> Any:
        validate_tool_call(name, arguments, allow_writes=False)
        return await self._inner.call_tool(
            name,
            arguments,
            allow_writes=False,
            actor_user_id=actor_user_id,
            actor_google_email=actor_google_email,
        )

    async def list_tools(
        self,
        *,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> list[str]:
        if isinstance(self._inner, StreamableHTTPWorkspaceMCPClient):
            available = await self._inner.list_tools(
                read_only=True,
                actor_user_id=actor_user_id,
                actor_google_email=actor_google_email,
            )
        else:
            available = await self._inner.list_tools(
                actor_user_id=actor_user_id,
                actor_google_email=actor_google_email,
            )
        return [t for t in available if t in READ_ONLY_TOOLS]

    async def health_check(self) -> bool:
        return await self._inner.health_check()


def _is_retryable_error(exc: Exception) -> bool:
    """Classify transient network/quota errors safe to retry on read-only calls."""
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError, ConnectionError)):
        return True
    msg = str(exc).lower()
    return any(
        token in msg
        for token in (
            "429",
            "rate limit",
            "quota",
            "temporarily unavailable",
            "503",
            "502",
            "504",
            "connection reset",
        )
    )


def _extract_mcp_result(result: Any) -> Any:
    """Normalize FastMCP CallToolResult objects into plain Python structures."""
    if result is None or isinstance(result, (str, int, float, bool, dict, list)):
        return result
    data = getattr(result, "data", None)
    if data is not None:
        return data
    content = getattr(result, "content", None)
    if isinstance(content, list) and content:
        texts = [getattr(item, "text", None) for item in content]
        texts = [t for t in texts if t is not None]
        if len(texts) == 1:
            raw = texts[0]
            try:
                return json.loads(raw)
            except (ValueError, TypeError):
                return raw
        if texts:
            return "\n".join(texts)
    return str(result)


def _normalize_tools_header(value: str | None) -> str:
    """Validate and normalize a non-empty ASCII `X-MCP-Tools` header (fail closed)."""
    if value is None:
        raise ToolNotAllowedError("Missing required X-MCP-Tools header value")
    tokens = sorted({t.strip() for t in value.split(",") if t.strip()})
    if not tokens:
        raise ToolNotAllowedError("Blank or malformed X-MCP-Tools header value")
    for token in tokens:
        if not token.isascii() or not re.fullmatch(r"[A-Za-z0-9_]+", token):
            raise ToolNotAllowedError(f"Malformed tool name in X-MCP-Tools header: {token!r}")
    return ",".join(tokens)


class StreamableHTTPWorkspaceMCPClient:
    """Real Streamable HTTP MCP client backed by FastMCP `Client`."""

    def __init__(
        self,
        url: str,
        *,
        auth_token: str | None = None,
        gateway_signer: GatewayIdentitySigner | None = None,
        access_token_provider: AccessTokenProvider | None = None,
        timeout_seconds: float = 15.0,
        max_concurrency: int = 5,
        max_retries: int = 2,
        backoff_base: float = 0.25,
    ) -> None:
        self.url = url
        self.auth_token = auth_token
        self.gateway_signer = gateway_signer
        self.access_token_provider = access_token_provider
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self._semaphore = asyncio.Semaphore(max_concurrency)

    async def _headers(
        self,
        *,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
        allowed_tools_header: str | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        # Single-store delegated mode: send the user's short-lived Google access token
        # (never a refresh token!) so workspace-mcp operates purely as a stateless Resource Server.
        if self.access_token_provider is not None and actor_user_id:
            delegated_token = await self.access_token_provider(actor_user_id)
            if not delegated_token:
                raise WorkspaceMCPError("Delegated access token provider returned empty token")
            headers["Authorization"] = f"Bearer {delegated_token}"
        elif self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        if self.gateway_signer is not None and actor_user_id and actor_google_email:
            headers.update(
                self.gateway_signer.build_headers(
                    user_id=actor_user_id, google_email=actor_google_email
                )
            )
        if allowed_tools_header is not None:
            headers[MCP_TOOLS_HEADER] = _normalize_tools_header(allowed_tools_header)
        return headers

    async def _build_fastmcp_client(
        self,
        *,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
        allowed_tools_header: str | None = None,
    ) -> Any:
        try:
            from fastmcp import Client
            from fastmcp.client.transports import StreamableHttpTransport
        except ImportError as exc:
            raise WorkspaceMCPError(
                "fastmcp>=4.1.2 is required for StreamableHTTPWorkspaceMCPClient"
            ) from exc

        headers = await self._headers(
            actor_user_id=actor_user_id,
            actor_google_email=actor_google_email,
            allowed_tools_header=allowed_tools_header,
        )
        transport = StreamableHttpTransport(url=self.url, headers=headers)
        return Client(transport, timeout=self.timeout_seconds)

    async def list_tools(
        self,
        *,
        read_only: bool = False,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> list[str]:
        if self.gateway_signer is not None and (not actor_user_id or not actor_google_email):
            raise WorkspaceMCPError(
                "Authenticated actor_user_id and actor_google_email are required "
                "to list MCP tools in gateway identity mode"
            )
        if self.access_token_provider is not None and not actor_user_id:
            raise WorkspaceMCPError(
                "Authenticated actor_user_id is required to list MCP tools "
                "in stateless OAuth 2.1 mode"
            )
        header_val = _normalize_tools_header(READ_ONLY_TOOLS_HEADER) if read_only else None
        async with self._semaphore:
            client = await self._build_fastmcp_client(
                actor_user_id=actor_user_id,
                actor_google_email=actor_google_email,
                allowed_tools_header=header_val,
            )
            try:
                async with asyncio.timeout(self.timeout_seconds):
                    async with client:
                        tools = await client.list_tools()
                        return [str(t.name) for t in tools]
            except Exception as exc:
                raise WorkspaceMCPError(f"Failed to list MCP tools: {type(exc).__name__}") from exc

    async def health_check(self) -> bool:
        """Probe the MCP server's HTTP `/health` endpoint (works in stateless OAuth 2.1 mode)."""
        import httpx

        health_url = self.url.removesuffix("/").removesuffix("/mcp") + "/health"
        try:
            async with httpx.AsyncClient(timeout=min(self.timeout_seconds, 5.0)) as http:
                resp = await http.get(health_url)
                if resp.status_code == 200:
                    return True
        except Exception:
            pass
        # Never fall back to unauthenticated list_tools() in stateless OAuth 2.1 or gateway mode.
        if self.access_token_provider is not None or self.gateway_signer is not None:
            return False
        try:
            await self.list_tools()
            return True
        except Exception:
            return False

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        allow_writes: bool = False,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> Any:
        safe_args = validate_tool_call(name, arguments, allow_writes=allow_writes)

        # Prevent cross-account confusion and match upstream `google_workspace_mcp`
        # `_user_email_is_managed()` (`is_oauth21_enabled() or is_trust_gateway_identity()`):
        # in OAuth 2.1 delegated-token or trusted-gateway mode, the server derives the
        # Google identity from the verified credential and strips `user_google_email`
        # from the registered FastMCP tool schema.
        user_email_managed = (
            self.gateway_signer is not None or self.access_token_provider is not None
        )
        target_email = str(safe_args.get("user_google_email", "")).strip().lower()
        if self.gateway_signer is not None:
            if not actor_user_id or not actor_google_email:
                raise WorkspaceMCPError(
                    "Authenticated actor_user_id and actor_google_email are required "
                    "in gateway identity mode"
                )
            if target_email and target_email != actor_google_email.strip().lower():
                raise ToolNotAllowedError(
                    "Tool argument user_google_email does not match authenticated Google account"
                )
        elif self.access_token_provider is not None:
            if not actor_user_id:
                raise WorkspaceMCPError(
                    "Authenticated actor_user_id is required in delegated access-token mode"
                )
            if (
                actor_google_email
                and target_email
                and target_email != actor_google_email.strip().lower()
            ):
                raise ToolNotAllowedError(
                    "Tool argument user_google_email does not match authenticated Google account"
                )

        wire_args = (
            {k: v for k, v in safe_args.items() if k != "user_google_email"}
            if user_email_managed
            else safe_args
        )

        is_read = name in READ_ONLY_TOOLS
        attempts = (self.max_retries + 1) if is_read else 1
        # Ask workspace-mcp's ToolsetHeaderMiddleware to enforce per-request narrowing:
        # - Read-only calls expose strictly READ_ONLY_TOOLS on the server side.
        # - Approved write calls expose strictly the single approved write tool (`name`).
        # Fail closed via `_normalize_tools_header` so a blank/missing header is never sent.
        allowed_tools_header = _normalize_tools_header(
            READ_ONLY_TOOLS_HEADER if (not allow_writes or is_read) else name
        )

        last_exc: Exception | None = None
        for attempt in range(attempts):
            started = time.perf_counter()
            try:
                async with self._semaphore:
                    client = await self._build_fastmcp_client(
                        actor_user_id=actor_user_id,
                        actor_google_email=actor_google_email,
                        allowed_tools_header=allowed_tools_header,
                    )
                    async with asyncio.timeout(self.timeout_seconds):
                        async with client:
                            raw_result = await client.call_tool(name, wire_args)
                            normalized = _extract_mcp_result(raw_result)
                            metrics.inc(f"mcp.call.{name}.ok")
                            metrics.observe_ms(
                                f"mcp.call.{name}.ms",
                                (time.perf_counter() - started) * 1000.0,
                            )
                            return normalized
            except ToolNotAllowedError:
                raise
            except TimeoutError as exc:
                last_exc = exc
                metrics.inc(f"mcp.call.{name}.timeout")
                if not is_read:
                    # NEVER retry ambiguous writes!
                    raise AmbiguousExecutionError(
                        f"Timed out while executing write tool '{name}'; outcome unknown"
                    ) from exc
            except Exception as exc:
                last_exc = exc
                metrics.inc(f"mcp.call.{name}.error")
                if not is_read or not _is_retryable_error(exc):
                    code = getattr(exc, "code", None)
                    status_code = getattr(exc, "status_code", None)
                    detail = redact_text(str(exc))
                    meta = " ".join(
                        p
                        for p in (
                            f"code={code}" if code is not None else "",
                            f"status={status_code}" if status_code is not None else "",
                        )
                        if p
                    )
                    meta_str = f" [{meta}]" if meta else ""
                    raise WorkspaceMCPError(
                        f"MCP tool '{name}' failed{meta_str}: {type(exc).__name__}: {detail}"
                    ) from exc

            if attempt < attempts - 1:
                delay = min(4.0, self.backoff_base * (2**attempt))
                jitter = delay * random.uniform(0.0, 0.25)
                await asyncio.sleep(delay + jitter)

        raise WorkspaceMCPError(
            f"MCP tool '{name}' exhausted {attempts} attempts: {type(last_exc).__name__}"
        ) from last_exc


class MockWorkspaceMCPClient:
    """Controlled in-memory Workspace MCP double for unit, integration, and security tests.

    Mimics exact `google_workspace_mcp` v2.10.2 tool names and output semantics.
    """

    def __init__(
        self,
        *,
        sheet_values: dict[tuple[str, str], str] | None = None,
        gmail_messages: list[dict[str, Any]] | None = None,
        calendar_events: list[dict[str, Any]] | None = None,
        freebusy_busy: list[dict[str, str]] | None = None,
        fail_next_tool: dict[str, Exception] | None = None,
    ) -> None:
        self.sheet_values = sheet_values or {}
        self.gmail_messages = gmail_messages or []
        self.calendar_events = calendar_events or []
        self.freebusy_busy = freebusy_busy or []
        self.fail_next_tool = fail_next_tool or {}
        self.created_drafts: list[dict[str, Any]] = []
        self.created_events: list[dict[str, Any]] = []
        self.call_history: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(
        self,
        *,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> list[str]:
        return sorted(
            [
                "get_spreadsheet_info",
                "read_sheet_values",
                "search_gmail_messages",
                "get_gmail_message_content",
                "get_gmail_messages_content_batch",
                "list_calendars",
                "get_events",
                "query_freebusy",
                "draft_gmail_message",
                "manage_event",
            ]
        )

    async def health_check(self) -> bool:
        return True

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        allow_writes: bool = False,
        actor_user_id: str | None = None,
        actor_google_email: str | None = None,
    ) -> Any:
        safe_args = validate_tool_call(name, arguments, allow_writes=allow_writes)
        target_email = str(safe_args.get("user_google_email", "")).strip().lower()
        if (
            actor_google_email
            and target_email
            and target_email != actor_google_email.strip().lower()
        ):
            raise ToolNotAllowedError("Cross-account tool call blocked: user_google_email mismatch")
        self.call_history.append((name, safe_args))

        if name in self.fail_next_tool:
            exc = self.fail_next_tool.pop(name)
            raise exc

        if name == "read_sheet_values":
            sid = str(safe_args.get("spreadsheet_id", ""))
            rng = str(safe_args.get("range_name", "A1:Z1000"))
            return self.sheet_values.get(
                (sid, rng),
                self.sheet_values.get(
                    (sid, "*"),
                    "Row\tName\tEmail\tTopic\tPreferred_Time\tStatus\n"
                    "2\tAsha Rao\tasha@example.com\tQ1 Review\t2026-12-22T10:00:00Z\tPending\n",
                ),
            )

        if name == "get_spreadsheet_info":
            return {
                "spreadsheet_id": safe_args.get("spreadsheet_id"),
                "title": "Pending Meetings",
                "sheets": ["Sheet1"],
            }

        if name == "list_spreadsheets":
            return [{"id": "mock-sheet-1", "name": "Pending Meetings"}]

        if name == "search_gmail_messages":
            query = str(safe_args.get("query", "")).lower()
            max_n = int(safe_args.get("page_size", 10))
            terms = [t for t in re.split(r"\s+", query) if t]
            matched = []
            for msg in self.gmail_messages:
                haystack = (
                    f"{msg.get('subject', '')} {msg.get('from', '')} {msg.get('body', '')}".lower()
                )
                if not terms or any(t in haystack for t in terms):
                    matched.append(
                        {
                            "id": msg["id"],
                            "thread_id": msg.get("thread_id", msg["id"]),
                            "subject": msg.get("subject", ""),
                            "from": msg.get("from", ""),
                        }
                    )
            return matched[:max_n]

        if name == "get_gmail_message_content":
            mid = safe_args.get("message_id")
            for msg in self.gmail_messages:
                if msg["id"] == mid:
                    return msg
            raise WorkspaceMCPError(f"Message '{mid}' not found")

        if name == "get_gmail_messages_content_batch":
            ids = set(safe_args.get("message_ids") or [])
            return [m for m in self.gmail_messages if m["id"] in ids]

        if name == "list_calendars":
            return [{"id": "primary", "summary": "Primary Calendar", "primary": True}]

        if name == "get_events":
            return self.calendar_events[: int(safe_args.get("max_results", 25))]

        if name == "query_freebusy":
            return {
                "time_min": safe_args.get("time_min"),
                "time_max": safe_args.get("time_max"),
                "busy": self.freebusy_busy,
            }

        if name == "draft_gmail_message":
            draft_id = f"draft_{uuid.uuid4().hex[:12]}"
            record = {"draft_id": draft_id, **safe_args}
            self.created_drafts.append(record)
            return {"id": draft_id, "status": "draft_created", "to": safe_args.get("to")}

        if name == "manage_event":
            event_id = f"evt_{uuid.uuid4().hex[:12]}"
            record = {"event_id": event_id, **safe_args}
            self.created_events.append(record)
            return {"id": event_id, "status": "event_created", "summary": safe_args.get("summary")}

        raise ToolNotAllowedError(f"Unhandled mock tool: {name}")


def build_workspace_mcp_client(
    settings: Settings,
    *,
    gateway_signer: GatewayIdentitySigner | None = None,
    access_token_provider: AccessTokenProvider | None = None,
) -> WorkspaceToolClient:
    """Create the configured Workspace MCP client."""
    if settings.workspace_mcp_mode == "mock":
        if settings.is_production:
            raise RuntimeError("Mock MCP client is strictly forbidden in production")
        logger.warning("Using MockWorkspaceMCPClient (WORKSPACE_MCP_MODE=mock)")
        return MockWorkspaceMCPClient()
    return StreamableHTTPWorkspaceMCPClient(
        url=settings.workspace_mcp_url,
        auth_token=settings.workspace_mcp_auth_token,
        gateway_signer=gateway_signer,
        access_token_provider=access_token_provider,
        timeout_seconds=settings.workspace_mcp_timeout_seconds,
        max_concurrency=settings.workspace_mcp_max_concurrency,
        max_retries=settings.workspace_mcp_max_retries,
    )


# Export verifier alias for convenient imports
__all__ = [
    "AmbiguousExecutionError",
    "GatewayIdentityVerifier",
    "MockWorkspaceMCPClient",
    "ReadOnlyToolGuard",
    "StreamableHTTPWorkspaceMCPClient",
    "WorkspaceMCPError",
    "WorkspaceToolClient",
    "build_workspace_mcp_client",
]
