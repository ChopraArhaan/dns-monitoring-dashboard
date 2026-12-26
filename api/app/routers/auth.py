"""Phase 11 Authentication, Sessions, 2FA, RBAC, SSE Tickets & Hash-Chained Audit router."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.provider import decrypt_secret
from app.auth.audit import append_audit_entry, verify_audit_chain
from app.auth.passwords import hash_password, validate_password_policy, verify_password
from app.auth.rbac import (
    ALL_ROLES,
    ROLE_ADMIN,
    get_jwt_signing_key,
    mark_public,
    require_permission,
)
from app.auth.tokens import (
    ACCESS_TOKEN_TTL_S,
    REFRESH_TOKEN_TTL_S,
    STREAM_TICKET_TTL_S,
    build_totp_uri,
    generate_opaque_token,
    generate_recovery_codes,
    generate_totp_secret,
    issue_access_token,
    sha256_hex,
    verify_csrf_double_submit,
    verify_totp_code,
)
from app.core.config import Settings
from app.core.security import encrypt_secret
from app.db.session import get_db
from app.models.auth import AuditLogEntry, AuthSession, BootstrapState, StreamTicket, User

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15


class BootstrapRequest(BaseModel):
    """One-time initial admin creation request."""

    bootstrap_token: str = Field(min_length=8, max_length=256)
    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=12, max_length=128)
    email: str | None = Field(default=None, max_length=255)


class LoginRequest(BaseModel):
    """Local account login request."""

    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=128)
    totp_code: str = Field(default="", max_length=32)


class UserCreateRequest(BaseModel):
    """Admin request to create a user account."""

    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=12, max_length=128)
    role: str = Field(default="viewer")
    email: str | None = Field(default=None, max_length=255)
    site_scope: str | None = Field(default=None, max_length=64)


class UserUpdateRequest(BaseModel):
    """Admin request to update user role, active flag, or site scope."""

    role: str | None = None
    is_active: bool | None = None
    site_scope: str | None = None


class TotpCodeRequest(BaseModel):
    """TOTP verification code payload."""

    code: str = Field(min_length=6, max_length=32)


class TotpDisableRequest(BaseModel):
    """Disable 2FA payload (requires password re-auth)."""

    password: str = Field(min_length=1, max_length=128)


def _set_auth_cookies(
    response: Response,
    *,
    access_token: str,
    refresh_token: str,
    csrf_token: str,
    secure: bool,
) -> None:
    response.set_cookie(
        "dns_access_token",
        access_token,
        max_age=ACCESS_TOKEN_TTL_S,
        httponly=True,
        secure=secure,
        samesite="lax",
    )
    response.set_cookie(
        "dns_refresh_token",
        refresh_token,
        max_age=REFRESH_TOKEN_TTL_S,
        httponly=True,
        secure=secure,
        samesite="lax",
    )
    response.set_cookie(
        "dns_csrf_token",
        csrf_token,
        max_age=REFRESH_TOKEN_TTL_S,
        httponly=False,
        secure=secure,
        samesite="lax",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie("dns_access_token")
    response.delete_cookie("dns_refresh_token")
    response.delete_cookie("dns_csrf_token")


def _check_csrf_if_cookie_auth(request: Request) -> None:
    if request.cookies.get("dns_access_token"):
        cookie_csrf = request.cookies.get("dns_csrf_token", "")
        header_csrf = request.headers.get("x-csrf-token", "")
        if not verify_csrf_double_submit(cookie_csrf, header_csrf):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token",
            )


@router.post("/bootstrap", status_code=status.HTTP_201_CREATED)
@mark_public
async def bootstrap_admin(
    payload: BootstrapRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Create the initial admin account using one-time AUTH_BOOTSTRAP_TOKEN, then disable."""
    settings: Settings = request.app.state.settings
    expected = settings.auth_bootstrap_token.strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bootstrap token is not configured on the server",
        )
    state = (
        await db.execute(select(BootstrapState).order_by(BootstrapState.id.asc()).limit(1))
    ).scalar_one_or_none()
    if state is not None and state.completed:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial admin bootstrap has already been completed",
        )
    if not hmac.compare_digest(payload.bootstrap_token.strip(), expected):
        await append_audit_entry(
            db,
            action="auth.bootstrap",
            outcome="deny",
            source_ip=request.client.host if request.client else "",
            details={"reason": "invalid_bootstrap_token"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid bootstrap token",
        )
    ok, reason = validate_password_policy(payload.password)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reason)

    admin = User(
        username=payload.username.strip(),
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=ROLE_ADMIN,
        is_active=True,
    )
    db.add(admin)
    if state is None:
        state = BootstrapState(
            completed=True, completed_by=admin.username, completed_at=datetime.now(UTC)
        )
        db.add(state)
    else:
        state.completed = True
        state.completed_by = admin.username
        state.completed_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(admin)
    await append_audit_entry(
        db,
        action="auth.bootstrap",
        actor_id=admin.id,
        actor_username=admin.username,
        actor_role=admin.role,
        resource=f"user:{admin.id}",
        source_ip=request.client.host if request.client else "",
        outcome="allow",
    )
    return {"id": admin.id, "username": admin.username, "role": admin.role, "bootstrap": "complete"}


@router.post("/login")
@mark_public
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Authenticate local user with Argon2id, progressive lockout, optional TOTP, and cookies."""
    settings: Settings = request.app.state.settings
    if settings.oidc_disable_local_login:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Local login is disabled; use SSO"
        )
    src_ip = request.client.host if request.client else ""
    user = (
        await db.execute(select(User).where(User.username == payload.username.strip()))
    ).scalar_one_or_none()
    now = datetime.now(UTC)

    # Constant-time verify even when user does not exist (enumeration resistance)
    pw_ok = verify_password(payload.password, user.password_hash if user else "")

    locked = False
    if user is not None and user.locked_until is not None:
        lu = (
            user.locked_until.replace(tzinfo=UTC)
            if user.locked_until.tzinfo is None
            else user.locked_until
        )
        locked = lu > now

    if user is None or not user.is_active or locked or not pw_ok:
        if user is not None and not locked and not pw_ok:
            user.failed_login_count += 1
            if user.failed_login_count >= MAX_FAILED_LOGINS:
                user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
            await db.commit()
        await append_audit_entry(
            db,
            action="auth.login",
            actor_username=payload.username.strip(),
            outcome="deny",
            source_ip=src_ip,
            details={"reason": "invalid_credentials_or_locked"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Optional TOTP 2FA verification (accepts recovery code too)
    if user.totp_enabled:
        secret = decrypt_secret(user.totp_secret_encrypted, settings.notification_encryption_key)
        code = payload.totp_code.strip()
        totp_ok = verify_totp_code(secret, code)
        if not totp_ok and code:
            ch = sha256_hex(code)
            if ch in (user.recovery_code_hashes or []):
                user.recovery_code_hashes = [c for c in user.recovery_code_hashes if c != ch]
                totp_ok = True
        if not totp_ok:
            await append_audit_entry(
                db,
                action="auth.login_2fa",
                actor_id=user.id,
                actor_username=user.username,
                actor_role=user.role,
                outcome="deny",
                source_ip=src_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Valid 2FA code required",
            )

    user.failed_login_count = 0
    user.locked_until = None

    refresh_raw, refresh_hash = generate_opaque_token(32)
    family_raw, _ = generate_opaque_token(16)
    sess = AuthSession(
        user_id=user.id,
        family_id=family_raw,
        refresh_token_hash=refresh_hash,
        ip_address=src_ip[:64],
        user_agent=request.headers.get("user-agent", "")[:255],
        expires_at=now + timedelta(seconds=REFRESH_TOKEN_TTL_S),
    )
    db.add(sess)
    await db.commit()
    await db.refresh(sess)

    access_token = issue_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        session_id=sess.id,
        signing_key=get_jwt_signing_key(settings),
    )
    csrf_token, _ = generate_opaque_token(16)
    _set_auth_cookies(
        response,
        access_token=access_token,
        refresh_token=refresh_raw,
        csrf_token=csrf_token,
        secure=settings.auth_cookie_secure,
    )
    await append_audit_entry(
        db,
        action="auth.login",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role,
        resource=f"session:{sess.id}",
        source_ip=src_ip,
        outcome="allow",
    )
    return {
        "user": {"id": user.id, "username": user.username, "role": user.role},
        "session_id": sess.id,
        "access_token": access_token,
        "refresh_token": refresh_raw,
        "csrf_token": csrf_token,
    }


@router.post("/refresh")
@mark_public
async def refresh_session(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Rotate refresh token; reuse of a rotated token revokes the ENTIRE session family."""
    settings: Settings = request.app.state.settings
    # Prefer explicit JSON body token if present (for non-browser clients), else httpOnly cookie.
    raw = ""
    if request.headers.get("content-type", "").startswith("application/json"):
        body = await request.json()
        raw = str(body.get("refresh_token", ""))
    if not raw:
        raw = request.cookies.get("dns_refresh_token", "")
    if not raw:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token missing"
        )

    token_hash = sha256_hex(raw)
    sess = (
        await db.execute(select(AuthSession).where(AuthSession.refresh_token_hash == token_hash))
    ).scalar_one_or_none()

    if sess is None:
        # Check if this token was previously rotated -> REUSE ATTACK! Revoke entire family.
        reused = (
            await db.execute(
                select(AuthSession).where(AuthSession.previous_token_hash == token_hash)
            )
        ).scalar_one_or_none()
        if reused is not None:
            fam_rows = (
                (
                    await db.execute(
                        select(AuthSession).where(AuthSession.family_id == reused.family_id)
                    )
                )
                .scalars()
                .all()
            )
            for row in fam_rows:
                row.revoked = True
                row.revoked_reason = "refresh_token_reuse_detected"
            await db.commit()
            await append_audit_entry(
                db,
                action="auth.refresh_reuse",
                actor_id=reused.user_id,
                resource=f"family:{reused.family_id}",
                source_ip=request.client.host if request.client else "",
                outcome="deny",
                details={"revoked_sessions": len(fam_rows)},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or reused refresh token",
        )

    now = datetime.now(UTC)
    exp = sess.expires_at.replace(tzinfo=UTC) if sess.expires_at.tzinfo is None else sess.expires_at
    if sess.revoked or exp <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or revoked"
        )

    user = (await db.execute(select(User).where(User.id == sess.user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive")

    new_raw, new_hash = generate_opaque_token(32)
    sess.previous_token_hash = sess.refresh_token_hash
    sess.refresh_token_hash = new_hash
    sess.last_used_at = now
    await db.commit()

    access_token = issue_access_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        session_id=sess.id,
        signing_key=get_jwt_signing_key(settings),
    )
    csrf_token, _ = generate_opaque_token(16)
    _set_auth_cookies(
        response,
        access_token=access_token,
        refresh_token=new_raw,
        csrf_token=csrf_token,
        secure=settings.auth_cookie_secure,
    )
    return {"access_token": access_token, "refresh_token": new_raw, "csrf_token": csrf_token}


@router.post("/logout")
@mark_public
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Revoke current session and clear cookies."""
    raw = request.cookies.get("dns_refresh_token", "")
    if raw:
        sess = (
            await db.execute(
                select(AuthSession).where(AuthSession.refresh_token_hash == sha256_hex(raw))
            )
        ).scalar_one_or_none()
        if sess is not None:
            sess.revoked = True
            sess.revoked_reason = "user_logout"
            await db.commit()
    _clear_auth_cookies(response)
    return {"status": "logged_out"}


@router.post("/logout-all")
async def logout_all(
    request: Request,
    response: Response,
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Revoke all active sessions for the current user."""
    _check_csrf_if_cookie_auth(request)
    rows = (
        (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.user_id == actor["user_id"], AuthSession.revoked.is_(False)
                )
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        row.revoked = True
        row.revoked_reason = "logout_all"
    await db.commit()
    _clear_auth_cookies(response)
    return {"revoked_count": len(rows)}


@router.get("/me")
async def me(actor: dict[str, Any] = Depends(require_permission("events:read"))) -> dict[str, Any]:
    """Return current authenticated principal."""
    return actor


@router.get("/sessions")
async def list_sessions(
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List current user's sessions (IDOR-safe: strictly scoped to actor.user_id)."""
    rows = (
        (
            await db.execute(
                select(AuthSession)
                .where(AuthSession.user_id == actor["user_id"])
                .order_by(AuthSession.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": s.id,
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "revoked": s.revoked,
            "revoked_reason": s.revoked_reason,
            "created_at": s.created_at.isoformat(),
            "last_used_at": s.last_used_at.isoformat(),
        }
        for s in rows
    ]


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: int,
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Revoke a session owned by the current user (IDOR-safe)."""
    sess = (
        await db.execute(
            select(AuthSession).where(
                AuthSession.id == session_id, AuthSession.user_id == actor["user_id"]
            )
        )
    ).scalar_one_or_none()
    if sess is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    sess.revoked = True
    sess.revoked_reason = "manual_revoke"
    await db.commit()
    return {"status": "revoked"}


@router.post("/2fa/enroll")
async def enroll_2fa(
    request: Request,
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Generate TOTP secret & provisioning URI (does not enable until verified)."""
    settings: Settings = request.app.state.settings
    user = (await db.execute(select(User).where(User.id == actor["user_id"]))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    secret = generate_totp_secret()
    user.totp_secret_encrypted = encrypt_secret(secret, settings.notification_encryption_key)
    await db.commit()
    return {
        "otpauth_uri": build_totp_uri(secret, user.username),
        "secret_for_setup": secret,
    }


@router.post("/2fa/verify")
async def verify_and_enable_2fa(
    payload: TotpCodeRequest,
    request: Request,
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Confirm TOTP code, enable 2FA, and return single-use recovery codes once."""
    settings: Settings = request.app.state.settings
    user = (await db.execute(select(User).where(User.id == actor["user_id"]))).scalar_one_or_none()
    if user is None or not user.totp_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="2FA not enrolled")
    secret = decrypt_secret(user.totp_secret_encrypted, settings.notification_encryption_key)
    if not verify_totp_code(secret, payload.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code")
    plain_codes, hashed_codes = generate_recovery_codes(8)
    user.totp_enabled = True
    user.recovery_code_hashes = hashed_codes
    await db.commit()
    await append_audit_entry(
        db,
        action="auth.2fa_enable",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role,
        resource=f"user:{user.id}",
        outcome="allow",
    )
    return {"totp_enabled": True, "recovery_codes": plain_codes}


@router.post("/2fa/disable")
async def disable_2fa(
    payload: TotpDisableRequest,
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Disable 2FA after password re-authentication."""
    user = (await db.execute(select(User).where(User.id == actor["user_id"]))).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Re-authentication failed"
        )
    user.totp_enabled = False
    user.totp_secret_encrypted = ""
    user.recovery_code_hashes = []
    await db.commit()
    await append_audit_entry(
        db,
        action="auth.2fa_disable",
        actor_id=user.id,
        actor_username=user.username,
        actor_role=user.role,
        resource=f"user:{user.id}",
        outcome="allow",
    )
    return {"totp_enabled": False}


@router.post("/stream-ticket")
async def create_stream_ticket(
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Issue a short-lived single-use SSE stream ticket."""
    raw, hashed = generate_opaque_token(24)
    exp = datetime.now(UTC) + timedelta(seconds=STREAM_TICKET_TTL_S)
    db.add(
        StreamTicket(
            ticket_hash=hashed,
            user_id=actor["user_id"],
            session_id=actor["sid"],
            expires_at=exp,
        )
    )
    await db.commit()
    return {"ticket": raw, "expires_at": exp.isoformat()}


@router.get("/users")
async def list_users(
    actor: dict[str, Any] = Depends(require_permission("users:manage")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List users (admin only)."""
    rows = (await db.execute(select(User).order_by(User.id.asc()))).scalars().all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role,
            "site_scope": u.site_scope,
            "is_active": u.is_active,
            "totp_enabled": u.totp_enabled,
        }
        for u in rows
    ]


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreateRequest,
    actor: dict[str, Any] = Depends(require_permission("users:manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Create a user account (admin only)."""
    if payload.role not in ALL_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid role: {payload.role}"
        )
    ok, reason = validate_password_policy(payload.password)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reason)
    user = User(
        username=payload.username.strip(),
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        site_scope=payload.site_scope,
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    await append_audit_entry(
        db,
        action="users.create",
        actor_id=actor["user_id"],
        actor_username=actor["username"],
        actor_role=actor["role"],
        resource=f"user:{user.id}",
        outcome="allow",
        details={"role": user.role, "username": user.username},
    )
    return {"id": user.id, "username": user.username, "role": user.role}


@router.patch("/users/{user_id}")
async def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    actor: dict[str, Any] = Depends(require_permission("users:manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Update a user's role, active flag, or site scope (admin only)."""
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if payload.role is not None:
        if payload.role not in ALL_ROLES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid role: {payload.role}"
            )
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.site_scope is not None:
        user.site_scope = payload.site_scope
    await db.commit()
    await append_audit_entry(
        db,
        action="users.update",
        actor_id=actor["user_id"],
        actor_username=actor["username"],
        actor_role=actor["role"],
        resource=f"user:{user.id}",
        outcome="allow",
        details={"role": user.role, "is_active": user.is_active},
    )
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "is_active": user.is_active,
    }


@router.get("/audit")
async def get_audit_log(
    limit: int = Query(default=100, ge=1, le=500),
    actor: dict[str, Any] = Depends(require_permission("audit:read")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List hash-chained security audit log entries (admin only)."""
    rows = (
        (await db.execute(select(AuditLogEntry).order_by(AuditLogEntry.seq.desc()).limit(limit)))
        .scalars()
        .all()
    )
    return [
        {
            "seq": r.seq,
            "prev_hash": r.prev_hash,
            "entry_hash": r.entry_hash,
            "actor_username": r.actor_username,
            "actor_role": r.actor_role,
            "action": r.action,
            "resource": r.resource,
            "source_ip": r.source_ip,
            "outcome": r.outcome,
            "details": r.details,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/audit/verify")
async def verify_audit(
    actor: dict[str, Any] = Depends(require_permission("audit:read")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Verify the entire SHA-256 audit log hash chain (admin only)."""
    return await verify_audit_chain(db)
