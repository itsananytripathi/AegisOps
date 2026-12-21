"""Pinned HS256 JWT authentication with revocable server-side sessions.

Replaces the insecure upstream API-key/body-username pattern:
- Never trusts user_id/username supplied in request JSON.
- Always pins `algorithms=["HS256"]` on decode to prevent algorithm confusion.
- Enforces short-lived expiration, required claims, and server-side revocation.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegisops.config import Settings
from aegisops.storage.crypto import hash_password, verify_password
from aegisops.storage.db import UserRecord, UserSessionRecord, ensure_utc

JWT_ALGORITHM = "HS256"
SESSION_COOKIE_NAME = "aegisops_session"


@dataclass(frozen=True)
class AuthenticatedUser:
    user_id: str
    email: str
    display_name: str
    google_account_email: str | None
    timezone: str
    session_id: str


def create_user(
    db: Session,
    *,
    email: str,
    password: str,
    display_name: str,
    timezone: str = "UTC",
) -> UserRecord:
    """Register a new user with scrypt-hashed password."""
    normalized_email = email.strip().lower()
    existing = db.scalar(select(UserRecord).where(UserRecord.email == normalized_email))
    if existing is not None:
        raise ValueError("An account with this email already exists")

    user = UserRecord(
        user_id=f"usr_{uuid.uuid4().hex}",
        email=normalized_email,
        display_name=display_name.strip() or normalized_email.split("@")[0],
        password_hash=hash_password(password),
        timezone=timezone or "UTC",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def authenticate_credentials(db: Session, *, email: str, password: str) -> UserRecord | None:
    """Verify email/password using constant-time scrypt check."""
    normalized_email = email.strip().lower()
    user = db.scalar(select(UserRecord).where(UserRecord.email == normalized_email))
    if user is None or not user.is_active:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def issue_session_token(
    db: Session,
    *,
    user: UserRecord,
    settings: Settings,
) -> tuple[str, UserSessionRecord]:
    """Create a revocable DB session and sign a short-lived pinned HS256 JWT."""
    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=settings.session_ttl_minutes)
    session_id = f"ses_{uuid.uuid4().hex}"

    session_row = UserSessionRecord(
        session_id=session_id,
        user_id=user.user_id,
        created_at=now,
        expires_at=expires_at,
        revoked_at=None,
    )
    db.add(session_row)
    db.commit()
    db.refresh(session_row)

    payload = {
        "sub": user.user_id,
        "sid": session_id,
        "email": user.email,
        "type": "session",
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.effective_secret_key(), algorithm=JWT_ALGORITHM)
    return token, session_row


def revoke_session(db: Session, *, session_id: str, user_id: str) -> bool:
    """Revoke a session owned by user_id."""
    session_row = db.scalar(
        select(UserSessionRecord).where(
            UserSessionRecord.session_id == session_id,
            UserSessionRecord.user_id == user_id,
        )
    )
    if session_row is None:
        return False
    session_row.revoked_at = datetime.now(UTC)
    db.commit()
    return True


def verify_session_token(
    db: Session,
    *,
    token: str,
    settings: Settings,
) -> AuthenticatedUser:
    """Decode JWT with pinned HS256 algorithm and confirm active DB session."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        claims = jwt.decode(
            token,
            settings.effective_secret_key(),
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "sid", "exp", "iat", "type"]},
        )
    except jwt.PyJWTError as exc:
        raise unauthorized from exc

    if claims.get("type") != "session":
        raise unauthorized

    user_id = claims["sub"]
    session_id = claims["sid"]

    session_row = db.get(UserSessionRecord, session_id)
    if session_row is None or session_row.user_id != user_id:
        raise unauthorized
    if session_row.revoked_at is not None:
        raise unauthorized
    if ensure_utc(session_row.expires_at) <= datetime.now(UTC):
        raise unauthorized

    user = db.get(UserRecord, user_id)
    if user is None or not user.is_active:
        raise unauthorized

    return AuthenticatedUser(
        user_id=user.user_id,
        email=user.email,
        display_name=user.display_name,
        google_account_email=user.google_account_email,
        timezone=user.timezone,
        session_id=session_id,
    )


def extract_bearer_or_cookie_token(request: Request) -> str | None:
    """Extract session JWT from Authorization Bearer header or HttpOnly cookie."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        return cookie_token.strip()
    return None


def make_current_user_dependency(get_db_dep, settings: Settings):
    """Build a FastAPI dependency resolving the authenticated user for the app instance."""

    def _current_user(
        request: Request,
        db: Session = Depends(get_db_dep),
    ) -> AuthenticatedUser:
        token = extract_bearer_or_cookie_token(request)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return verify_session_token(db, token=token, settings=settings)

    return _current_user
