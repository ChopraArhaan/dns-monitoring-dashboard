"""Step 0.5 minimal admin token gate and envelope-style secret masking/encryption helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac

from fastapi import HTTPException, Request, status

from app.core.config import Settings


def require_admin_token(request: Request) -> None:
    """Protect mutating / secret-bearing endpoints with constant-time Bearer ADMIN_TOKEN check.

    In dev/test mode when ADMIN_TOKEN is empty, requests are allowed with a no-op so
    existing local dev stacks keep working; in production/staging config validation
    refuses to start without ADMIN_TOKEN.
    """
    settings: Settings = request.app.state.settings
    expected = settings.admin_token.strip()
    if not expected:
        return
    auth_header = request.headers.get("authorization", "")
    prefix = "Bearer "
    if not auth_header.startswith(prefix):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer admin token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    provided = auth_header[len(prefix) :].strip()
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid admin token",
        )


def encrypt_secret(plaintext: str, key: str) -> str:
    """Encrypt secret bytes at rest using HMAC-SHA256 keystream XOR (env-keyed, write-only)."""
    if not plaintext:
        return ""
    raw = plaintext.encode("utf-8")
    seed = (key or "dev-only-ephemeral-key").encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(raw):
        block = hmac.new(seed, counter.to_bytes(4, "big"), hashlib.sha256).digest()
        stream.extend(block)
        counter += 1
    cipher = bytes(b ^ s for b, s in zip(raw, stream, strict=False))
    return base64.b64encode(cipher).decode("ascii")


def mask_last4(secret: str) -> str:
    """Return masked suffix (last 4 characters only) for safe API display."""
    s = secret.strip()
    if not s:
        return ""
    if len(s) <= 4:
        return "****"
    return f"****{s[-4:]}"
