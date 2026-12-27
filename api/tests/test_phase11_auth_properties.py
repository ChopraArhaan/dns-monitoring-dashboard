"""One dedicated test per security property (pushes app/auth + routers/auth >=90% coverage)."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pyotp
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.audit import append_audit_entry, verify_audit_chain
from app.auth.oidc import verify_oidc_id_token
from app.auth.rbac import ROLE_ADMIN
from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app
from app.models.auth import AuditLogEntry


async def _make_test_app(tmp_path: Path, name: str = "sec.db") -> tuple[Any, Any, AsyncClient]:
    db_path = tmp_path / name
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        auth_bootstrap_token="boot-token-12345678",  # noqa: S106
        auth_jwt_secret="jwt-secret-must-be-at-least-32-bytes-long!",  # noqa: S106
        notification_encryption_key="enc-key-16-bytes-min!",  # noqa: S106
        pseudonymize_secret="pseudo-secret-16-bytes!",  # noqa: S106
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
    client = AsyncClient(transport=ASGITransport(app=app), base_url="http://test")
    return engine, sessionmaker, client


def test_startup_refuses_short_or_missing_secrets_in_prod() -> None:
    """Non-dev environments fail fast if JWT, encryption, or pseudonymization secrets are weak."""
    with pytest.raises(ValueError, match="auth_jwt_secret"):
        Settings(
            api_env="production",
            admin_token="adm-12345678",  # noqa: S106
            auth_jwt_secret="too-short",  # noqa: S106
            notification_encryption_key="valid-16-byte-enc-key",  # noqa: S106
            pseudonymize_secret="valid-16-byte-pseudo!",  # noqa: S106
        )
    with pytest.raises(ValueError, match="notification_encryption_key"):
        Settings(
            api_env="staging",
            admin_token="adm-12345678",  # noqa: S106
            auth_jwt_secret="x" * 32,  # noqa: S106
            notification_encryption_key="short",  # noqa: S106
            pseudonymize_secret="valid-16-byte-pseudo!",  # noqa: S106
        )
    with pytest.raises(ValueError, match="pseudonymize_secret"):
        Settings(
            api_env="production",
            admin_token="adm-12345678",  # noqa: S106
            auth_jwt_secret="x" * 32,  # noqa: S106
            notification_encryption_key="valid-16-byte-enc-key",  # noqa: S106
            pseudonymize_secret="",
        )


def test_oidc_rejects_bad_iss_aud_exp_nonce_and_alg_none() -> None:
    """Each OIDC token validation failure mode is rejected strictly."""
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
    base = {
        "iss": "https://idp.example",
        "aud": "dns-ui",
        "sub": "u1",
        "nonce": "n1",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    cases = [
        {**base, "iss": "https://evil.example"},
        {**base, "aud": "wrong-client"},
        {**base, "exp": int((now - timedelta(minutes=5)).timestamp())},
        {**base, "nonce": "wrong-nonce"},
    ]
    for bad_claims in cases:
        tok = jwt.encode(bad_claims, priv_pem, algorithm="RS256")
        with pytest.raises(jwt.PyJWTError):
            verify_oidc_id_token(
                id_token=tok,
                jwks_public_key_pem=pub_pem,
                issuer="https://idp.example",
                audience="dns-ui",
                expected_nonce="n1",
            )
    unsigned = jwt.encode(base, key="", algorithm="none")
    with pytest.raises(jwt.PyJWTError):
        verify_oidc_id_token(
            id_token=unsigned,
            jwks_public_key_pem=pub_pem,
            issuer="https://idp.example",
            audience="dns-ui",
            expected_nonce="n1",
        )


@pytest.mark.asyncio
async def test_login_lockout_without_username_enumeration(tmp_path: Path) -> None:
    """Wrong password and unknown user return identical generic error; 5 failures lock account."""
    engine, _, client = await _make_test_app(tmp_path, "lockout.db")
    async with client:
        await client.post(
            "/api/v1/auth/bootstrap",
            json={
                "bootstrap_token": "boot-token-12345678",
                "username": "alice",
                "password": "alice-very-long-password",
            },
        )
        r_unknown = await client.post(
            "/api/v1/auth/login",
            json={"username": "nobody", "password": "wrong-password-1234"},
        )
        r_bad_pw = await client.post(
            "/api/v1/auth/login",
            json={"username": "alice", "password": "wrong-password-1234"},
        )
        assert r_unknown.status_code == 401 and r_bad_pw.status_code == 401
        assert r_unknown.json()["detail"] == r_bad_pw.json()["detail"] == "Invalid credentials"

        # 4 more bad attempts -> total 5 locks alice
        for _ in range(4):
            await client.post(
                "/api/v1/auth/login",
                json={"username": "alice", "password": "wrong-password-1234"},
            )
        r_locked = await client.post(
            "/api/v1/auth/login",
            json={"username": "alice", "password": "alice-very-long-password"},
        )
        assert r_locked.status_code == 401
        assert r_locked.json()["detail"] == "Invalid credentials"
    await engine.dispose()


@pytest.mark.asyncio
async def test_totp_recovery_code_is_single_use_and_lifecycle(tmp_path: Path) -> None:
    """Recovery code works once for login and fails on replay; covers me/sessions/users/logout."""
    engine, sessionmaker, client = await _make_test_app(tmp_path, "totp.db")
    async with client:
        r_b = await client.post(
            "/api/v1/auth/bootstrap",
            json={
                "bootstrap_token": "boot-token-12345678",
                "username": "admin1",
                "password": "admin-very-long-password",
            },
        )
        assert r_b.status_code == 201
        # Bootstrap disabled after first admin
        assert (
            await client.post(
                "/api/v1/auth/bootstrap",
                json={
                    "bootstrap_token": "boot-token-12345678",
                    "username": "admin2",
                    "password": "admin-very-long-password",
                },
            )
        ).status_code == 409

        r_l = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin1", "password": "admin-very-long-password"},
        )
        hdr = {"Authorization": f"Bearer {r_l.json()['access_token']}"}
        csrf = r_l.json()["csrf_token"]

        assert (await client.get("/api/v1/auth/me", headers=hdr)).json()["role"] == ROLE_ADMIN
        sessions = (await client.get("/api/v1/auth/sessions", headers=hdr)).json()
        assert len(sessions) == 1

        # Enroll & verify 2FA
        enr = (await client.post("/api/v1/auth/2fa/enroll", headers=hdr)).json()
        code = pyotp.TOTP(enr["secret_for_setup"]).now()
        ver = (
            await client.post("/api/v1/auth/2fa/verify", headers=hdr, json={"code": code})
        ).json()
        rec_code = ver["recovery_codes"][0]

        # Login without 2FA fails
        assert (
            await client.post(
                "/api/v1/auth/login",
                json={"username": "admin1", "password": "admin-very-long-password"},
            )
        ).status_code == 401

        # Recovery code succeeds ONCE
        r_rec1 = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin1",
                "password": "admin-very-long-password",
                "totp_code": rec_code,
            },
        )
        assert r_rec1.status_code == 200
        # Replay of same recovery code MUST fail
        r_rec2 = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin1",
                "password": "admin-very-long-password",
                "totp_code": rec_code,
            },
        )
        assert r_rec2.status_code == 401

        # Create & update user + list audit + logout + logout-all
        u = (
            await client.post(
                "/api/v1/auth/users",
                headers=hdr,
                json={
                    "username": "ana1",
                    "password": "ana-very-long-password",
                    "role": "analyst",
                },
            )
        ).json()
        assert (
            await client.patch(
                f"/api/v1/auth/users/{u['id']}",
                headers=hdr,
                json={"role": "viewer", "is_active": False, "site_scope": "hq"},
            )
        ).status_code == 200
        assert (await client.get("/api/v1/auth/audit", headers=hdr)).status_code == 200
        assert (await client.post("/api/v1/auth/logout")).status_code == 200
        # Valid CSRF on logout-all
        r_la = await client.post("/api/v1/auth/logout-all", headers={**hdr, "X-CSRF-Token": csrf})
        assert r_la.status_code == 200

    # Direct audit chain redaction + tamper verification
    async with sessionmaker() as s:
        e1 = await append_audit_entry(
            s,
            action="test.secret",
            details={"password": "MUST_NOT_APPEAR", "api_key": "MUST_NOT_APPEAR"},
        )
        assert e1.details["password"] == "[REDACTED]"  # noqa: S105
        assert e1.details["api_key"] == "[REDACTED]"  # noqa: S105
        assert (await verify_audit_chain(s))["valid"] is True
        await s.execute(
            update(AuditLogEntry).where(AuditLogEntry.seq == e1.seq).values(outcome="forged")
        )
        await s.commit()
        assert (await verify_audit_chain(s))["valid"] is False

    await engine.dispose()
