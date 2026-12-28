# SPDX-License-Identifier: Apache-2.0
"""Real-HTTP role matrix & dnsdash CLI verification tests (Phase 12b)."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.cli import main as cli_main
from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app


def test_dnsdash_cli_init_secrets_and_missing_rules_dir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`dnsdash init-secrets` writes 0600 file without printing secret values to stdout."""
    out_file = tmp_path / ".env.secrets"
    rc = cli_main(["init-secrets", "--output", str(out_file)])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "Wrote 5 generated secret keys" in stdout
    content = out_file.read_text(encoding="utf-8")
    assert "AUTH_JWT_SECRET=" in content
    assert "NOTIFICATION_ENCRYPTION_KEY=" in content
    assert "PSEUDONYMIZE_SECRET=" in content
    # Secret values must NEVER appear in stdout logs
    for line in content.splitlines():
        _, val = line.split("=", 1)
        assert val not in stdout
    assert cli_main(["rules", "test", "nonexistent_dir_xyz"]) == 2


@pytest.mark.asyncio
async def test_real_http_role_matrix_enforces_401_403_200(tmp_path: Path) -> None:
    """Execute real HTTP requests across anonymous/viewer/analyst/admin roles."""
    db_path = tmp_path / "matrix.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        auth_bootstrap_token="boot-matrix-123456",  # noqa: S106
        auth_jwt_secret="jwt-matrix-secret-at-least-32-bytes!",  # noqa: S106
        notification_encryption_key="enc-matrix-16-bytes!",  # noqa: S106
        pseudonymize_secret="pseudo-matrix-16b!",  # noqa: S106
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
        # Anonymous: public allowed, protected 401
        assert (await client.get("/version")).status_code == 200
        assert (await client.get("/api/v1/auth/me")).status_code == 401
        assert (await client.get("/api/v1/auth/users")).status_code == 401
        assert (await client.get("/api/v1/auth/audit")).status_code == 401
        assert (await client.get("/api/v1/sensors/")).status_code == 401

        # Bootstrap & login admin
        await client.post(
            "/api/v1/auth/bootstrap",
            json={
                "bootstrap_token": "boot-matrix-123456",
                "username": "adm",
                "password": "admin-long-password-123",
            },
        )
        adm_tok = (
            await client.post(
                "/api/v1/auth/login",
                json={"username": "adm", "password": "admin-long-password-123"},
            )
        ).json()["access_token"]
        adm_hdr = {"Authorization": f"Bearer {adm_tok}"}

        # Create viewer + analyst
        for uname, role in [("viewer1", "viewer"), ("analyst1", "analyst")]:
            r_u = await client.post(
                "/api/v1/auth/users",
                headers=adm_hdr,
                json={"username": uname, "password": f"{uname}-long-password-123", "role": role},
            )
            assert r_u.status_code == 201

        vw_tok = (
            await client.post(
                "/api/v1/auth/login",
                json={"username": "viewer1", "password": "viewer1-long-password-123"},
            )
        ).json()["access_token"]
        an_tok = (
            await client.post(
                "/api/v1/auth/login",
                json={"username": "analyst1", "password": "analyst1-long-password-123"},
            )
        ).json()["access_token"]

        matrix = [
            ("/api/v1/auth/me", adm_tok, 200),
            ("/api/v1/auth/me", an_tok, 200),
            ("/api/v1/auth/me", vw_tok, 200),
            ("/api/v1/auth/users", adm_tok, 200),
            ("/api/v1/auth/users", an_tok, 403),
            ("/api/v1/auth/users", vw_tok, 403),
            ("/api/v1/auth/audit", adm_tok, 200),
            ("/api/v1/auth/audit", an_tok, 403),
            ("/api/v1/auth/audit", vw_tok, 403),
            ("/api/v1/sensors/", adm_tok, 200),
            ("/api/v1/sensors/", an_tok, 200),
            ("/api/v1/sensors/", vw_tok, 200),
            ("/api/v1/privacy/subject/export?client_ip=10.0.0.1", adm_tok, 200),
            ("/api/v1/privacy/subject/export?client_ip=10.0.0.1", an_tok, 403),
            ("/api/v1/privacy/subject/export?client_ip=10.0.0.1", vw_tok, 403),
        ]
        for path, tok, expected in matrix:
            r = await client.get(path, headers={"Authorization": f"Bearer {tok}"})
            assert r.status_code == expected, f"{path} expected {expected} got {r.status_code}"

    await engine.dispose()
