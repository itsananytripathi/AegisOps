"""Least-privilege Google OAuth 2.0 flow with PKCE (S256), CSRF state, and encrypted storage.

AegisOps maintains a single authoritative encrypted refresh-token store in PostgreSQL/SQLite.
Every authorization request generates a single-use CSPRNG `state` parameter stored server-side
alongside an encrypted PKCE `code_verifier`, closing the CSRF vulnerability found in the
upstream Google-Workspace-Agent reference.
"""

from __future__ import annotations

import logging
import secrets
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegisops.config import GOOGLE_MVP_SCOPES, Settings
from aegisops.storage.crypto import SecretCipher, generate_pkce_pair
from aegisops.storage.db import OAuthStateRecord, UserRecord, WorkspaceTokenRecord, ensure_utc

logger = logging.getLogger(__name__)


class OAuthConfigurationError(RuntimeError):
    """Raised when Google OAuth client credentials are not configured."""


class OAuthFlowError(ValueError):
    """Raised when an OAuth state/callback/refresh fails validation."""


# Explicitly forbidden overbroad Google OAuth scopes that must NEVER be accepted/requested.
FORBIDDEN_OAUTH_SCOPES: frozenset[str] = frozenset(
    {
        "https://mail.google.com/",
        "https://www.googleapis.com/auth/gmail.modify",
        "https://www.googleapis.com/auth/gmail.send",
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/calendar",
        "https://www.googleapis.com/auth/drive",
    }
)


def validate_granted_scopes(scopes: list[str]) -> list[str]:
    """Fail-closed validation preventing overbroad scopes from being accepted."""
    normalized = sorted({s.strip() for s in scopes if s and s.strip()})
    if not normalized:
        raise OAuthFlowError("Google token response contained no OAuth scopes")
    forbidden_found = sorted(set(normalized) & FORBIDDEN_OAUTH_SCOPES)
    if forbidden_found:
        raise OAuthFlowError(
            f"Overbroad forbidden OAuth scope(s) rejected: {', '.join(forbidden_found)}"
        )
    return normalized


class GoogleOAuthService:
    """Handles PKCE + state OAuth lifecycle, token encryption, refresh, and revocation."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self._cipher = SecretCipher(settings.effective_encryption_secret())
        self._http_client = http_client

    def _require_client_config(self) -> tuple[str, str]:
        if not self.settings.google_client_id or not self.settings.google_client_secret:
            raise OAuthConfigurationError(
                "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be configured"
            )
        return self.settings.google_client_id, self.settings.google_client_secret

    def build_authorization_url(
        self,
        db: Session,
        *,
        user_id: str,
        login_hint: str | None = None,
    ) -> tuple[str, str]:
        """Generate CSRF state, PKCE pair, persist state record, and return (auth_url, state)."""
        client_id, _ = self._require_client_config()
        state = secrets.token_urlsafe(32)
        verifier, challenge = generate_pkce_pair()
        now = datetime.now(UTC)
        expires_at = now + timedelta(minutes=self.settings.oauth_state_ttl_minutes)

        record = OAuthStateRecord(
            state=state,
            user_id=user_id,
            encrypted_code_verifier=self._cipher.encrypt(verifier),
            redirect_uri=self.settings.google_oauth_redirect_uri,
            created_at=now,
            expires_at=expires_at,
            consumed_at=None,
        )
        db.add(record)
        db.commit()

        params = {
            "client_id": client_id,
            "redirect_uri": self.settings.google_oauth_redirect_uri,
            "response_type": "code",
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "false",
            "scope": " ".join(GOOGLE_MVP_SCOPES),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if login_hint:
            params["login_hint"] = login_hint

        url = f"{self.settings.google_auth_url}?{urllib.parse.urlencode(params)}"
        return url, state

    def consume_state(self, db: Session, *, state: str) -> tuple[str, str, str]:
        """Validate and atomically consume a single-use OAuth state record.

        Returns (user_id, code_verifier, redirect_uri).
        """
        if not state:
            raise OAuthFlowError("Missing OAuth state parameter")
        record = db.get(OAuthStateRecord, state)
        if record is None:
            raise OAuthFlowError("Invalid OAuth state parameter")
        if record.consumed_at is not None:
            raise OAuthFlowError("OAuth state parameter has already been used")
        if ensure_utc(record.expires_at) <= datetime.now(UTC):
            raise OAuthFlowError("OAuth state parameter has expired")

        record.consumed_at = datetime.now(UTC)
        verifier = self._cipher.decrypt(record.encrypted_code_verifier)
        db.commit()
        return record.user_id, verifier, record.redirect_uri

    async def exchange_code(
        self,
        db: Session,
        *,
        code: str,
        state: str,
        expected_user_id: str | None = None,
    ) -> WorkspaceTokenRecord:
        """Complete OAuth callback, fetch verified Google email, and encrypt tokens at rest."""
        client_id, client_secret = self._require_client_config()
        if not code:
            raise OAuthFlowError("Missing authorization code")

        user_id, code_verifier, redirect_uri = self.consume_state(db, state=state)
        if expected_user_id is not None and user_id != expected_user_id:
            raise OAuthFlowError("OAuth state does not belong to the authenticated user")

        token_payload = {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "code_verifier": code_verifier,
            "grant_type": "authorization_code",
            "redirect_uri": redirect_uri,
        }

        async def _do_exchange(client: httpx.AsyncClient) -> tuple[dict[str, Any], dict[str, Any]]:
            token_resp = await client.post(
                self.settings.google_token_url,
                data=token_payload,
                timeout=self.settings.workspace_mcp_timeout_seconds,
            )
            if token_resp.status_code != 200:
                raise OAuthFlowError("Google token exchange failed")
            tokens = token_resp.json()
            access_token = tokens.get("access_token")
            if not access_token:
                raise OAuthFlowError("Google token response omitted access_token")

            userinfo_resp = await client.get(
                self.settings.google_userinfo_url,
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=self.settings.workspace_mcp_timeout_seconds,
            )
            if userinfo_resp.status_code != 200:
                raise OAuthFlowError("Failed to verify Google account identity")
            return tokens, userinfo_resp.json()

        if self._http_client is not None:
            tokens, userinfo = await _do_exchange(self._http_client)
        else:
            async with httpx.AsyncClient() as client:
                tokens, userinfo = await _do_exchange(client)

        google_email = str(userinfo.get("email", "")).strip().lower()
        if not google_email or userinfo.get("email_verified") is False:
            raise OAuthFlowError("Google account email is missing or unverified")

        granted_scopes = validate_granted_scopes(
            str(tokens.get("scope", "")).split() or list(GOOGLE_MVP_SCOPES)
        )
        expires_in = int(tokens.get("expires_in", 3600))
        expires_at = datetime.now(UTC) + timedelta(seconds=expires_in)

        return self.store_tokens(
            db,
            user_id=user_id,
            google_email=google_email,
            access_token=tokens["access_token"],
            refresh_token=tokens.get("refresh_token", ""),
            scopes=granted_scopes,
            expires_at=expires_at,
        )

    def store_tokens(
        self,
        db: Session,
        *,
        user_id: str,
        google_email: str,
        access_token: str,
        refresh_token: str,
        scopes: list[str],
        expires_at: datetime,
    ) -> WorkspaceTokenRecord:
        """Encrypt and persist Google Workspace tokens for a user."""
        existing = db.scalar(
            select(WorkspaceTokenRecord).where(WorkspaceTokenRecord.user_id == user_id)
        )
        enc_access = self._cipher.encrypt(access_token)
        enc_refresh = self._cipher.encrypt(refresh_token) if refresh_token else ""

        if existing is None:
            row = WorkspaceTokenRecord(
                user_id=user_id,
                google_email=google_email.lower(),
                encrypted_access_token=enc_access,
                encrypted_refresh_token=enc_refresh,
                scopes_json=scopes,
                expires_at=expires_at,
            )
            db.add(row)
        else:
            existing.google_email = google_email.lower()
            existing.encrypted_access_token = enc_access
            if enc_refresh:
                existing.encrypted_refresh_token = enc_refresh
            existing.scopes_json = scopes
            existing.expires_at = expires_at
            row = existing

        user = db.get(UserRecord, user_id)
        if user is not None:
            user.google_account_email = google_email.lower()

        db.commit()
        db.refresh(row)
        return row

    def get_status(self, db: Session, *, user_id: str) -> dict[str, Any]:
        """Return non-sensitive Workspace connection metadata."""
        row = db.scalar(select(WorkspaceTokenRecord).where(WorkspaceTokenRecord.user_id == user_id))
        if row is None:
            return {"connected": False, "google_email": None, "scopes": [], "expires_at": None}
        return {
            "connected": True,
            "google_email": row.google_email,
            "scopes": row.scopes_json,
            "expires_at": ensure_utc(row.expires_at).isoformat(),
            "has_refresh_token": bool(row.encrypted_refresh_token),
        }

    async def get_valid_access_token(self, db: Session, *, user_id: str) -> str:
        """Decrypt access token, refreshing automatically when within 60s of expiry."""
        row = db.scalar(select(WorkspaceTokenRecord).where(WorkspaceTokenRecord.user_id == user_id))
        if row is None:
            raise OAuthFlowError("No Google Workspace account is connected")

        if ensure_utc(row.expires_at) > datetime.now(UTC) + timedelta(seconds=60):
            return self._cipher.decrypt(row.encrypted_access_token)

        if not row.encrypted_refresh_token:
            raise OAuthFlowError("Stored token expired and no refresh token is available")

        client_id, client_secret = self._require_client_config()
        refresh_token = self._cipher.decrypt(row.encrypted_refresh_token)
        payload = {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }

        async def _refresh(client: httpx.AsyncClient) -> dict[str, Any]:
            resp = await client.post(
                self.settings.google_token_url,
                data=payload,
                timeout=self.settings.workspace_mcp_timeout_seconds,
            )
            if resp.status_code != 200:
                raise OAuthFlowError("Failed to refresh Google OAuth token")
            return resp.json()

        if self._http_client is not None:
            data = await _refresh(self._http_client)
        else:
            async with httpx.AsyncClient() as client:
                data = await _refresh(client)

        new_access = data.get("access_token")
        if not new_access:
            raise OAuthFlowError("Google refresh response omitted access_token")

        expires_in = int(data.get("expires_in", 3600))
        row.encrypted_access_token = self._cipher.encrypt(new_access)
        row.expires_at = datetime.now(UTC) + timedelta(seconds=expires_in)
        db.commit()
        return new_access

    async def revoke_and_disconnect(self, db: Session, *, user_id: str) -> bool:
        """Revoke token at Google (best-effort) and remove encrypted credentials locally."""
        row = db.scalar(select(WorkspaceTokenRecord).where(WorkspaceTokenRecord.user_id == user_id))
        if row is None:
            return False

        token_to_revoke = ""
        try:
            token_to_revoke = (
                self._cipher.decrypt(row.encrypted_refresh_token)
                if row.encrypted_refresh_token
                else self._cipher.decrypt(row.encrypted_access_token)
            )
        except ValueError:
            logger.warning("Stored token could not be decrypted during disconnect")

        if token_to_revoke:
            try:

                async def _revoke(client: httpx.AsyncClient) -> None:
                    await client.post(
                        self.settings.google_revoke_url,
                        params={"token": token_to_revoke},
                        timeout=self.settings.workspace_mcp_timeout_seconds,
                    )

                if self._http_client is not None:
                    await _revoke(self._http_client)
                else:
                    async with httpx.AsyncClient() as client:
                        await _revoke(client)
            except Exception as exc:
                logger.warning("Remote token revocation failed: %s", type(exc).__name__)

        db.delete(row)
        user = db.get(UserRecord, user_id)
        if user is not None:
            user.google_account_email = None
        db.commit()
        return True
