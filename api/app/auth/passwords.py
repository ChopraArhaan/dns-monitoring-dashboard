"""Argon2id password hashing, password policy, and offline breached-password check."""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# Documented OWASP-recommended Argon2id parameters:
# m=65536 KiB (64 MiB), t=2 iterations, p=2 lanes
_HASHER = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)

# Offline common/breached password deny-list (no external network leakage of password prefixes)
_COMMON_BREACHED = frozenset(
    {
        "password1234",
        "password12345",
        "123456789012",
        "qwerty123456",
        "admin1234567",
        "letmein12345",
        "welcome12345",
        "changeme1234",
        "dnsmonitor12",
        "supersecret1",
    }
)

_DUMMY_HASH = _HASHER.hash("constant-time-dummy-password-never-matches-0000")

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


def validate_password_policy(password: str) -> tuple[bool, str]:
    """Validate password using length-over-complexity policy plus offline breached check."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters long"
    if len(password) > MAX_PASSWORD_LENGTH:
        return False, f"Password must not exceed {MAX_PASSWORD_LENGTH} characters"
    if password.strip().lower() in _COMMON_BREACHED:
        return False, "Password appears in the common/breached password list"
    return True, ""


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against an Argon2id hash (constant-time dummy on missing hash)."""
    target = password_hash if password_hash else _DUMMY_HASH
    try:
        ok = _HASHER.verify(target, password)
        return ok and bool(password_hash)
    except (VerifyMismatchError, InvalidHashError):
        return False
