"""Cryptographic primitives for AegisOps: encryption at rest, password hashing, canonical hashes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_FERNET_INFO = b"aegisops-token-encryption-v1"


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for cryptographic hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def canonical_parameters_hash(parameters: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of canonicalized action parameters."""
    digest = hashlib.sha256(canonical_json(parameters).encode("utf-8")).hexdigest()
    return digest


def derive_fernet(master_secret: str) -> Fernet:
    """Derive a URL-safe base64 32-byte Fernet key using HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_FERNET_INFO,
    )
    raw_key = hkdf.derive(master_secret.encode("utf-8"))
    return Fernet(base64.urlsafe_b64encode(raw_key))


class SecretCipher:
    """Encrypts and decrypts OAuth tokens and PKCE verifiers at rest."""

    def __init__(self, master_secret: str) -> None:
        self._fernet = derive_fernet(master_secret)

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError(
                "Failed to decrypt stored secret; key mismatch or corrupted data"
            ) from exc


def hash_password(password: str) -> str:
    """Hash a user password using stdlib scrypt with a random 16-byte salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    hash_b64 = base64.b64encode(derived).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${hash_b64}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a password against a stored scrypt hash using constant-time comparison."""
    try:
        scheme, n_str, r_str, p_str, salt_b64, hash_b64 = encoded_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(hash_b64.encode("ascii"))
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def generate_pkce_pair() -> tuple[str, str]:
    """Generate RFC 7636 S256 PKCE (code_verifier, code_challenge)."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge
