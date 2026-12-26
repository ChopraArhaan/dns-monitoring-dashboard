"""Comprehensive Phase 11 tests: Auth, RBAC, 2FA, OIDC/PKCE, CSRF, IDOR & audit chain."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pyotp
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.routing import APIRoute
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.audit import verify_audit_chain
from app.auth.oidc import (
    build_oidc_authorization_url,
    generate_pkce_pair,
    map_oidc_groups_to_role,
    validate_redirect_uri,
    verify_oidc_id_token,
)
from app.auth.passwords import hash_password, validate_password_policy, verify_password
from app.auth.rbac import ROLE_ADMIN, ROLE_ANALYST, ROLE_SENSOR, ROLE_VIEWER, has_permission
from app.auth.tokens import issue_access_token, verify_access_token, verify_csrf_double_submit
from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app
from app.models.auth import AuditLogEntry


def test_password_policy_argon2id_and_jwt_pinning() -> None:
    """Password policy enforces length + offline breached list; JWT rejects alg=none."""
    assert validate_password_policy("short")[0] is False
    assert validate_password_policy("password1234")[0] is False
    assert validate_password_policy("correct-horse-battery-staple")[0] is True

    h = hash_password("correct-horse-battery-staple")
    assert verify_password("correct-horse-battery-staple", h) is True
    assert verify_password("wrong-password-12345", h) is False
    assert verify_password("anything", "") is False

    tok = issue_access_token(
        user_id=1,
        username="alice",
        role=ROLE_ADMIN,
        session_id=10,
        signing_key="secret-k-at-least-32-bytes-long-0001",
    )
    claims = verify_access_token(tok, "secret-k-at-least-32-bytes-long-0001")
    assert claims["role"] == ROLE_ADMIN and claims["sid"] == 10

    # Reject algorithm "none"
    unsigned = jwt.encode(
        {"iss": "dns-monitoring-dashboard", "aud": "dns-monitoring-api", "sub": "1"},
        key="",
        algorithm="none",
    )
    with pytest.raises(jwt.PyJWTError):
        verify_access_token(unsigned, "secret-k-at-least-32-bytes-long-0001")

    assert verify_csrf_double_submit("abc123", "abc123") is True
    assert verify_csrf_double_submit("abc123", "xyz") is False
    assert verify_csrf_double_submit("", "abc") is False


def test_rbac_permission_matrix_and_auth_route_inventory() -> None:
    """Every role matches permission matrix; every /api/v1/auth route is declared."""
    assert has_permission(ROLE_ADMIN, "users:manage") is True
    assert has_permission(ROLE_ANALYST, "alerts:triage") is True
    assert has_permission(ROLE_ANALYST, "blocks:approve") is False
    assert has_permission(ROLE_VIEWER, "events:read") is True
    assert has_permission(ROLE_VIEWER, "alerts:triage") is False
    assert has_permission(ROLE_SENSOR, "ingest:write") is True
    assert has_permission(ROLE_SENSOR, "events:read") is False

    app = create_app(settings=Settings())
    missing: list[str] = []
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/api/v1/auth"):
            is_pub = getattr(route.endpoint, "__auth_public__", False)
            has_perm = any(
                getattr(dep.call, "__auth_permission__", None)
                for dep in route.dependant.dependencies
            )
            if not (is_pub or has_perm):
                missing.append(route.path)
    assert missing == [], f"Auth routes missing explicit marker/permission: {missing}"


def test_oidc_pkce_redirect_allowlist_and_rs256_id_token() -> None:
    """OIDC validates PKCE S256, exact redirect allowlist, RS256 ID token & nonce."""
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43 and len(challenge) >= 43
    url = build_oidc_authorization_url(
        authorization_endpoint="https://idp.example/auth",
        client_id="dns-ui",
        redirect_uri="https://dash.example/cb",
        state="st1",
        nonce="n1",
        code_challenge=challenge,
    )
    assert "code_challenge_method=S256" in url and "nonce=n1" in url
    assert validate_redirect_uri("https://dash.example/cb", ["https://dash.example/cb"]) is True
    assert validate_redirect_uri("https://evil.example/cb", ["https://dash.example/cb"]) is False
    assert map_oidc_groups_to_role(["soc-analysts"], {"soc-analysts": "analyst"}) == "analyst"
    assert map_oidc_groups_to_role(["unknown"], {"soc-admins": "admin"}) == "viewer"

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    now = datetime.now(UTC)
    id_tok = jwt.encode(
        {
            "iss": "https://idp.example",
            "aud": "dns-ui",
            "sub": "u-123",
            "nonce": "n1",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        priv_pem,
        algorithm="RS256",
    )
    verified = verify_oidc_id_token(
        id_token=id_tok,
        jwks_public_key_pem=pub_pem,
        issuer="https://idp.example",
        audience="dns-ui",
        expected_nonce="n1",
    )
    assert verified["sub"] == "u-123"
    with pytest.raises(jwt.InvalidTokenError):
        verify_oidc_id_token(
            id_token=id_tok,
            jwks_public_key_pem=pub_pem,
            issuer="https://idp.example",
            audience="dns-ui",
            expected_nonce="wrong-nonce",
        )


@pytest.mark.asyncio
async def test_bootstrap_login_2fa_refresh_reuse_idor_csrf_and_audit_tamper(
    tmp_path: Path,
) -> None:
    """End-to-end auth lifecycle, RBAC, reuse revocation, IDOR, CSRF & audit tamper check."""
    db_path = tmp_path / "auth.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        auth_bootstrap_token="boot-once-token-9999",  # noqa: S106
        auth_jwt_secret="jwt-signing-secret-test-9999-32bytes!",  # noqa: S106
        notification_encryption_key="enc-key-auth-test",  # noqa: S106
        admin_token="legacy-admin-token-1234",  # noqa: S106
    )
    engine, sessionmaker = create_engine_and_sessionmaker(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    app = create_app(settings=settings)

    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with sessionmaker() as sess:
            yield sess

    app.dependency_overrides[get_db] = override_db

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Bootstrap fails on bad token, succeeds once, then refuses replay
        r_bad_boot = await client.post(
            "/api/v1/auth/bootstrap",
            json={
                "bootstrap_token": "wrong-token-1234",
                "username": "admin1",
                "password": "admin-super-long-password",
            },
        )
        assert r_bad_boot.status_code == 403

        r_boot = await client.post(
            "/api/v1/auth/bootstrap",
            json={
                "bootstrap_token": "boot-once-token-9999",
                "username": "admin1",
                "password": "admin-super-long-password",
            },
        )
        assert r_boot.status_code == 201

        r_replay = await client.post(
            "/api/v1/auth/bootstrap",
            json={
                "bootstrap_token": "boot-once-token-9999",
                "username": "admin2",
                "password": "admin-super-long-password",
            },
        )
        assert r_replay.status_code == 409

        # 2. Login as admin1 -> get access, refresh, CSRF
        r_login = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin1", "password": "admin-super-long-password"},
        )
        assert r_login.status_code == 200
        tok_a = r_login.json()["access_token"]
        ref_1 = r_login.json()["refresh_token"]
        csrf_a = r_login.json()["csrf_token"]
        admin_hdr = {"Authorization": f"Bearer {tok_a}"}

        # 3. Rotate refresh token -> reusing ref_1 revokes ENTIRE family!
        r_rot = await client.post("/api/v1/auth/refresh", json={"refresh_token": ref_1})
        assert r_rot.status_code == 200
        ref_2 = r_rot.json()["refresh_token"]
        assert ref_2 != ref_1

        r_reuse = await client.post("/api/v1/auth/refresh", json={"refresh_token": ref_1})
        assert r_reuse.status_code == 401
        r_after_reuse = await client.post("/api/v1/auth/refresh", json={"refresh_token": ref_2})
        assert r_after_reuse.status_code == 401

        # Re-login to continue
        r_login2 = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin1", "password": "admin-super-long-password"},
        )
        tok_a = r_login2.json()["access_token"]
        admin_sid = r_login2.json()["session_id"]
        admin_hdr = {"Authorization": f"Bearer {tok_a}"}

        # 4. 2FA enroll -> verify -> disable (re-auth required)
        r_enr = await client.post("/api/v1/auth/2fa/enroll", headers=admin_hdr)
        assert r_enr.status_code == 200
        totp_secret = r_enr.json()["secret_for_setup"]
        code = pyotp.TOTP(totp_secret).now()
        r_ver = await client.post("/api/v1/auth/2fa/verify", headers=admin_hdr, json={"code": code})
        assert r_ver.status_code == 200 and len(r_ver.json()["recovery_codes"]) == 8
        r_dis_bad = await client.post(
            "/api/v1/auth/2fa/disable", headers=admin_hdr, json={"password": "wrong"}
        )
        assert r_dis_bad.status_code == 401
        r_dis = await client.post(
            "/api/v1/auth/2fa/disable",
            headers=admin_hdr,
            json={"password": "admin-super-long-password"},
        )
        assert r_dis.status_code == 200

        # 5. Create viewer & analyst; verify RBAC & IDOR protection
        r_vw = await client.post(
            "/api/v1/auth/users",
            headers=admin_hdr,
            json={
                "username": "viewer1",
                "password": "viewer-super-long-password",
                "role": "viewer",
            },
        )
        assert r_vw.status_code == 201
        r_vlogin = await client.post(
            "/api/v1/auth/login",
            json={"username": "viewer1", "password": "viewer-super-long-password"},
        )
        vw_hdr = {"Authorization": f"Bearer {r_vlogin.json()['access_token']}"}
        assert (await client.get("/api/v1/auth/users", headers=vw_hdr)).status_code == 403
        # IDOR: viewer cannot revoke admin's session
        assert (
            await client.delete(f"/api/v1/auth/sessions/{admin_sid}", headers=vw_hdr)
        ).status_code == 404

        # 6. Deprecated ADMIN_TOKEN shim still works for migration path
        r_legacy = await client.get(
            "/api/v1/auth/users", headers={"Authorization": "Bearer legacy-admin-token-1234"}
        )
        assert r_legacy.status_code == 200

        # 7. SSE single-use ticket + CSRF check on cookie-authed logout-all
        r_tkt = await client.post("/api/v1/auth/stream-ticket", headers=admin_hdr)
        assert r_tkt.status_code == 200 and r_tkt.json()["ticket"]

        assert csrf_a  # double-submit cookie set on login
        r_csrf_bad = await client.post(
            "/api/v1/auth/logout-all", headers={"X-CSRF-Token": "wrong-csrf"}
        )
        assert r_csrf_bad.status_code == 403

        # 8. Audit chain valid, then tampering breaks verification!
        r_av = await client.get("/api/v1/auth/audit/verify", headers=admin_hdr)
        assert r_av.status_code == 200 and r_av.json()["valid"] is True

        async with sessionmaker() as s:
            await s.execute(
                update(AuditLogEntry).where(AuditLogEntry.seq == 1).values(action="tampered")
            )
            await s.commit()
            broken = await verify_audit_chain(s)
            assert broken["valid"] is False and broken["broken_at_seq"] == 1

    await engine.dispose()
