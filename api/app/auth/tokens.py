"""JWT access tokens (PyJWT, pinned HS256), rotating refresh tokens, TOTP 2FA & CSRF."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pyotp

JWT_ISSUER = "dns-monitoring-dashboard"
JWT_AUDIENCE = "dns-monitoring-api"
ACCESS_TOKEN_TTL_S = 900  # 15 minutes
REFRESH_TOKEN_TTL_S = 60 * 60 * 24 * 7  # 7 days
STREAM_TICKET_TTL_S = 60  # 60 seconds single-use


def sha256_hex(value: str) -> str:
    """Return SHA-256 hex digest for storing opaque tokens/tickets hashed at rest."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def issue_access_token(
    *,
    user_id: int,
    username: str,
    role: str,
    session_id: int,
    signing_key: str,
    ttl_s: int = ACCESS_TOKEN_TTL_S,
) -> str:
    """Issue a short-lived signed JWT access token (HS256 pinned)."""
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "sub": str(user_id),
        "username": username,
        "role": role,
        "sid": session_id,
        "jti": secrets.token_hex(12),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_s)).timestamp()),
    }
    return jwt.encode(payload, signing_key, algorithm="HS256")


def verify_access_token(token: str, signing_key: str) -> dict[str, Any]:
    """Decode & validate a JWT access token, pinning HS256 and rejecting 'none'."""
    return jwt.decode(
        token,
        signing_key,
        algorithms=["HS256"],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        options={"require": ["iss", "aud", "sub", "exp", "iat", "role", "sid"]},
    )


def generate_opaque_token(nbytes: int = 32) -> tuple[str, str]:
    """Generate (plaintext_token, sha256_hash) pair."""
    raw = secrets.token_urlsafe(nbytes)
    return raw, sha256_hex(raw)


def generate_totp_secret() -> str:
    """Generate a base32 TOTP secret."""
    return pyotp.random_base32()


def build_totp_uri(secret: str, username: str, issuer: str = "DNS-Monitor") -> str:
    """Build otpauth:// provisioning URI for authenticator QR codes."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code with ±1 window tolerance."""
    if not secret or not code.strip().isdigit():
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Generate single-use recovery codes and their SHA-256 hashes."""
    plain: list[str] = []
    hashed: list[str] = []
    for _ in range(count):
        code = f"{secrets.token_hex(3)}-{secrets.token_hex(3)}"
        plain.append(code)
        hashed.append(sha256_hex(code))
    return plain, hashed


def verify_csrf_double_submit(cookie_token: str, header_token: str) -> bool:
    """Constant-time double-submit CSRF token check."""
    if not cookie_token or not header_token:
        return False
    return hmac.compare_digest(cookie_token.strip(), header_token.strip())
