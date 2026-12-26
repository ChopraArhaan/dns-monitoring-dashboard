"""RBAC roles, permission matrix, route inventory markers, and deprecated ADMIN_TOKEN shim."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from fastapi import Depends, HTTPException, Request, status

from app.auth.tokens import verify_access_token
from app.core.config import Settings

F = TypeVar("F", bound=Callable[..., Any])

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"
ROLE_SENSOR = "sensor"

ALL_ROLES = frozenset({ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER, ROLE_SENSOR})

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    ROLE_ADMIN: frozenset(
        {
            "events:read",
            "alerts:read",
            "alerts:triage",
            "blocks:propose",
            "blocks:approve",
            "config:read",
            "config:write",
            "ai:use",
            "ai:admin",
            "audit:read",
            "users:manage",
            "ingest:write",
            "sensors:manage",
            "privacy:manage",
            "intel:write",
            "investigation:write",
            "response:read",
        }
    ),
    ROLE_ANALYST: frozenset(
        {
            "events:read",
            "alerts:read",
            "alerts:triage",
            "blocks:propose",
            "config:read",
            "ai:use",
            "intel:write",
            "investigation:write",
            "response:read",
        }
    ),
    ROLE_VIEWER: frozenset(
        {
            "events:read",
            "alerts:read",
            "config:read",
            "response:read",
        }
    ),
    ROLE_SENSOR: frozenset({"ingest:write"}),
}


def has_permission(role: str, permission: str) -> bool:
    """Return True iff role grants the requested permission."""
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def mark_public(fn: F) -> F:
    """Explicitly mark a FastAPI route handler as public for the route inventory check."""
    fn.__auth_public__ = True  # type: ignore[attr-defined]
    return fn


def get_jwt_signing_key(settings: Settings) -> str:
    """Derive JWT signing key from configured env secret (fallback dev-only warning)."""
    return (
        getattr(settings, "auth_jwt_secret", "")
        or settings.admin_token
        or settings.notification_encryption_key
        or "dev-only-jwt-secret-change-in-production"
    )


def require_permission(permission: str) -> Callable[..., Any]:
    """FastAPI dependency enforcing RBAC permission check (deny by default)."""

    async def _checker(request: Request) -> dict[str, Any]:
        settings: Settings = request.app.state.settings
        # 1. Explicit Bearer header takes precedence over cookie for API/migration clients
        token = ""
        auth = request.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:].strip()
        if not token:
            token = request.cookies.get("dns_access_token", "")

        if token:
            # Backward-compat migration path for legacy ADMIN_TOKEN (1-release deprecation)
            legacy_admin = settings.admin_token.strip()
            if legacy_admin and token == legacy_admin:
                request.state.auth_deprecation = (
                    "ADMIN_TOKEN is deprecated; migrate to user accounts/RBAC (issue #38)."
                )
                return {
                    "user_id": 0,
                    "username": "legacy-admin-token",
                    "role": ROLE_ADMIN,
                    "sid": 0,
                }
            try:
                claims = verify_access_token(token, get_jwt_signing_key(settings))
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired access token",
                ) from exc
            role = str(claims.get("role", ""))
            if not has_permission(role, permission):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission denied: requires '{permission}'",
                )
            return {
                "user_id": int(claims["sub"]),
                "username": str(claims.get("username", "")),
                "role": role,
                "sid": int(claims.get("sid", 0)),
            }

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )

    _checker.__auth_permission__ = permission  # type: ignore[attr-defined]
    return _checker


def require_role_dep(permission: str) -> Any:
    """Convenience wrapper returning Depends(require_permission(permission))."""
    return Depends(require_permission(permission))
