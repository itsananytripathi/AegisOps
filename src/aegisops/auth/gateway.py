"""Cryptographically signed ES256 gateway identity assertions for the private MCP sidecar.

Compatible with `google_workspace_mcp` v2.10.2 `TRUST_GATEWAY_IDENTITY=true`:
- Uses a single asymmetric algorithm family (`ES256` / P-256).
- Exports a public JWKS document so the private MCP server verifies assertions without
  sharing any symmetric secret.
- Mints short-lived per-request JWTs binding `sub` (AegisOps user_id), `email` (verified
  Google account email), `iss`, `aud`, `iat`, `exp`, and unique `jti` (replay protection).
- Includes a fail-closed verifier for testing and gateway-side validation.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError

from aegisops.storage.db import DatabaseManager, GatewayJtiRecord

GATEWAY_ALGORITHM = "ES256"
DEFAULT_GATEWAY_HEADER = "x-aegisops-jwt-assertion"


class GatewayAssertionError(PermissionError):
    """Raised when a gateway identity assertion is missing, invalid, expired, or replayed."""


def _b64url_uint(value: int, length: int = 32) -> str:
    return (
        base64.urlsafe_b64encode(value.to_bytes(length, byteorder="big"))
        .rstrip(b"=")
        .decode("ascii")
    )


def _compute_kid(public_jwk: dict[str, Any]) -> str:
    canonical = json.dumps(
        {k: public_jwk[k] for k in ("crv", "kty", "x", "y")},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def generate_es256_private_key_pem() -> str:
    """Generate a new P-256 EC private key in PEM format (for dev/test or rotation)."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem.decode("ascii")


@dataclass(frozen=True)
class VerifiedGatewayIdentity:
    user_id: str
    email: str
    jti: str
    issuer: str
    audience: str


class GatewayIdentitySigner:
    """Signs short-lived ES256 identity assertions and exports their public JWKS."""

    def __init__(
        self,
        *,
        private_key_pem: str | None = None,
        issuer: str = "https://aegisops.internal",
        audience: str = "workspace-mcp",
        ttl_seconds: int = 60,
        header_name: str = DEFAULT_GATEWAY_HEADER,
    ) -> None:
        if ttl_seconds < 10 or ttl_seconds > 300:
            raise ValueError("Gateway assertion TTL must be between 10 and 300 seconds")
        self.issuer = issuer
        self.audience = audience
        self.ttl_seconds = ttl_seconds
        self.header_name = header_name.strip().lower()

        raw_pem = private_key_pem.strip() if private_key_pem else generate_es256_private_key_pem()
        # Allow env vars encoded with literal "\n" escapes
        raw_pem = raw_pem.replace("\\n", "\n")
        key_obj = serialization.load_pem_private_key(raw_pem.encode("utf-8"), password=None)
        if not isinstance(key_obj, ec.EllipticCurvePrivateKey) or not isinstance(
            key_obj.curve, ec.SECP256R1
        ):
            raise ValueError("Gateway private key must be an EC P-256 (SECP256R1) key for ES256")
        self._private_key = key_obj
        self._public_key = key_obj.public_key()
        pub_nums = self._public_key.public_numbers()
        jwk: dict[str, Any] = {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url_uint(pub_nums.x, 32),
            "y": _b64url_uint(pub_nums.y, 32),
            "use": "sig",
            "alg": GATEWAY_ALGORITHM,
        }
        jwk["kid"] = _compute_kid(jwk)
        self.kid = jwk["kid"]
        self._jwks = {"keys": [jwk]}

    def jwks(self) -> dict[str, Any]:
        """Return the public JWKS document suitable for `GATEWAY_IDENTITY_JWKS_URL`."""
        return {"keys": [dict(k) for k in self._jwks["keys"]]}

    def public_key_pem(self) -> bytes:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def sign_assertion(self, *, user_id: str, google_email: str) -> str:
        """Mint a short-lived ES256 assertion bound to one user and Google account."""
        clean_user = user_id.strip()
        clean_email = google_email.strip().lower()
        if not clean_user or not clean_email or "@" not in clean_email:
            raise ValueError("Valid user_id and google_email are required for gateway assertion")
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": clean_user,
            "email": clean_email,
            "iat": now,
            "exp": now + self.ttl_seconds,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(
            claims,
            self._private_key,
            algorithm=GATEWAY_ALGORITHM,
            headers={"kid": self.kid},
        )

    def build_headers(self, *, user_id: str, google_email: str) -> dict[str, str]:
        token = self.sign_assertion(user_id=user_id, google_email=google_email)
        return {self.header_name: token}


class JtiReplayStore(Protocol):
    """Protocol for single-use `jti` replay tracking across gateway instances."""

    def claim_jti(
        self,
        *,
        jti: str,
        issuer: str,
        audience: str,
        user_id: str,
        expires_at_epoch: int,
    ) -> bool:
        """Record `jti` if unseen. Returns True on first use, False on replay."""
        ...


class InMemoryJtiReplayStore:
    """Process-local replay cache (unit tests / single-process dev only)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen_jtis: dict[str, int] = {}

    def claim_jti(
        self,
        *,
        jti: str,
        issuer: str,
        audience: str,
        user_id: str,
        expires_at_epoch: int,
    ) -> bool:
        now = int(time.time())
        with self._lock:
            expired = [k for k, exp in self._seen_jtis.items() if exp <= now]
            for k in expired:
                self._seen_jtis.pop(k, None)
            if jti in self._seen_jtis:
                return False
            self._seen_jtis[jti] = expires_at_epoch
            return True


class DatabaseJtiReplayStore:
    """Shared SQL/PostgreSQL replay store safe across multiple gateway replicas."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self._db_manager = db_manager

    def claim_jti(
        self,
        *,
        jti: str,
        issuer: str,
        audience: str,
        user_id: str,
        expires_at_epoch: int,
    ) -> bool:
        now_dt = datetime.now(UTC)
        exp_dt = datetime.fromtimestamp(expires_at_epoch, tz=UTC)
        with self._db_manager.session() as db:
            # Prune already-expired entries opportunistically
            db.execute(delete(GatewayJtiRecord).where(GatewayJtiRecord.expires_at <= now_dt))
            db.add(
                GatewayJtiRecord(
                    jti=jti,
                    issuer=issuer,
                    audience=audience,
                    user_id=user_id,
                    seen_at=now_dt,
                    expires_at=exp_dt,
                )
            )
            try:
                db.commit()
                return True
            except IntegrityError:
                db.rollback()
                return False


class GatewayIdentityVerifier:
    """Fail-closed verifier with pinned ES256 algorithm, clock leeway, and shared jti store."""

    def __init__(
        self,
        *,
        public_key_pem: bytes,
        issuer: str,
        audience: str,
        enforce_single_use_jti: bool = True,
        leeway_seconds: int = 30,
        replay_store: JtiReplayStore | None = None,
    ) -> None:
        self._public_key_pem = public_key_pem
        self._issuer = issuer
        self._audience = audience
        self._enforce_single_use_jti = enforce_single_use_jti
        self._leeway_seconds = leeway_seconds
        self._replay_store: JtiReplayStore = replay_store or InMemoryJtiReplayStore()

    def verify(self, token: str, *, expected_email: str | None = None) -> VerifiedGatewayIdentity:
        if not token or not isinstance(token, str):
            raise GatewayAssertionError("Missing gateway identity assertion")
        try:
            claims = jwt.decode(
                token,
                self._public_key_pem,
                algorithms=[GATEWAY_ALGORITHM],
                issuer=self._issuer,
                audience=self._audience,
                leeway=self._leeway_seconds,
                options={
                    "require": ["iss", "aud", "sub", "email", "iat", "exp", "jti"],
                    "verify_aud": True,
                    "verify_iss": True,
                    "verify_exp": True,
                },
            )
        except jwt.PyJWTError as exc:
            raise GatewayAssertionError(
                f"Invalid gateway assertion ({type(exc).__name__})"
            ) from exc

        email = str(claims["email"]).strip().lower()
        sub = str(claims["sub"]).strip()
        jti = str(claims["jti"]).strip()
        exp = int(claims["exp"])
        if not email or "@" not in email or not sub or not jti:
            raise GatewayAssertionError("Gateway assertion missing required identity claims")

        if expected_email is not None and email != expected_email.strip().lower():
            raise GatewayAssertionError("Gateway assertion email does not match target account")

        if self._enforce_single_use_jti:
            accepted = self._replay_store.claim_jti(
                jti=jti,
                issuer=str(claims["iss"]),
                audience=str(claims["aud"]),
                user_id=sub,
                expires_at_epoch=exp + self._leeway_seconds,
            )
            if not accepted:
                raise GatewayAssertionError("Gateway assertion replay detected (duplicate jti)")

        return VerifiedGatewayIdentity(
            user_id=sub,
            email=email,
            jti=jti,
            issuer=str(claims["iss"]),
            audience=str(claims["aud"]),
        )
