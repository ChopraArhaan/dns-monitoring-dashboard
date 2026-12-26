"""Phase 11 tests: security headers/CSP, rate limits, body cap, multi-sensor & leader election."""

from __future__ import annotations

import time
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.hardening import InProcessRateLimiter
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.detection.leader import InMemoryLeaseLock, LeaderElector
from app.main import create_app


@pytest.mark.asyncio
async def test_security_headers_oversize_body_and_rate_limiter(tmp_path: Path) -> None:
    """Strict CSP (no unsafe-inline), HSTS, nosniff, 413 oversize body, and 429 rate limit."""
    db_path = tmp_path / "hard.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        api_max_request_bytes=128,
        api_rate_limit_per_minute=2,
    )
    app = create_app(settings=settings)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r = await client.get("/version")
        assert r.status_code == 200
        csp = r.headers["content-security-policy"]
        assert "unsafe-inline" not in csp
        assert "frame-ancestors 'none'" in csp
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert "max-age=" in r.headers["strict-transport-security"]

        r_big = await client.post(
            "/api/v1/auth/login",
            content=b"x" * 512,
            headers={"content-type": "application/json", "content-length": "512"},
        )
        assert r_big.status_code == 413

    lim = InProcessRateLimiter(limit_per_minute=2)
    assert lim.allow("c1")[0] is True
    assert lim.allow("c1")[0] is True
    allowed, retry = lim.allow("c1")
    assert allowed is False and retry >= 1


@pytest.mark.asyncio
async def test_multi_sensor_enroll_spoof_replay_clock_skew_and_revoke(tmp_path: Path) -> None:
    """Two sensors enroll with unique keys; spoofed id, replay, skew & revoked key rejected."""
    db_path = tmp_path / "sensors.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        sensor_enrollment_token="enroll-secret-9999",  # noqa: S106
        admin_token="adm-tok-sensors-1234",  # noqa: S106
        sensor_clock_skew_max_s=60,
    )
    engine, sessionmaker = create_engine_and_sessionmaker(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    app = create_app(settings=settings)

    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with sessionmaker() as sess:
            yield sess

    app.dependency_overrides[get_db] = override_db
    adm = {"Authorization": "Bearer adm-tok-sensors-1234"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post(
            "/api/v1/sensors/enroll",
            json={
                "enrollment_token": "enroll-secret-9999",
                "sensor_id": "sensor-hq",
                "site_label": "hq",
                "version": "1.0.0",
            },
        )
        assert r1.status_code == 201
        key1 = r1.json()["api_key"]

        r2 = await client.post(
            "/api/v1/sensors/enroll",
            json={
                "enrollment_token": "enroll-secret-9999",
                "sensor_id": "sensor-branch",
                "site_label": "branch",
                "version": "1.0.0",
            },
        )
        assert r2.status_code == 201
        key2 = r2.json()["api_key"]
        assert key1 != key2

        now = time.time()
        # Valid heartbeat
        r_hb = await client.post(
            "/api/v1/sensors/heartbeat",
            headers={"X-Sensor-Key": key1},
            json={"sensor_id": "sensor-hq", "timestamp_unix": now, "nonce": "nonce-0001"},
        )
        assert r_hb.status_code == 200

        # Replay nonce rejected
        r_rep = await client.post(
            "/api/v1/sensors/heartbeat",
            headers={"X-Sensor-Key": key1},
            json={"sensor_id": "sensor-hq", "timestamp_unix": now, "nonce": "nonce-0001"},
        )
        assert r_rep.status_code == 409

        # Spoofed sensor_id rejected
        r_spoof = await client.post(
            "/api/v1/sensors/heartbeat",
            headers={"X-Sensor-Key": key1},
            json={"sensor_id": "sensor-branch", "timestamp_unix": now, "nonce": "nonce-0002"},
        )
        assert r_spoof.status_code == 403

        # Excessive clock skew rejected
        r_skew = await client.post(
            "/api/v1/sensors/heartbeat",
            headers={"X-Sensor-Key": key1},
            json={"sensor_id": "sensor-hq", "timestamp_unix": now - 999, "nonce": "nonce-0003"},
        )
        assert r_skew.status_code == 400

        # Revoke sensor-hq -> immediately rejected
        assert (
            await client.post("/api/v1/sensors/sensor-hq/revoke", headers=adm)
        ).status_code == 200
        r_after = await client.post(
            "/api/v1/sensors/heartbeat",
            headers={"X-Sensor-Key": key1},
            json={"sensor_id": "sensor-hq", "timestamp_unix": now, "nonce": "nonce-0004"},
        )
        assert r_after.status_code == 401

        # Leader status endpoint responds
        r_ld = await client.get("/api/v1/sensors/leader-status")
        assert r_ld.status_code == 200 and "fencing_token" in r_ld.json()

    await engine.dispose()


@pytest.mark.asyncio
async def test_leader_election_single_active_and_failover() -> None:
    """Only one replica holds the lock; releasing promotes standby with higher fencing token."""
    shared = InMemoryLeaseLock()
    r1 = LeaderElector("api-1", lease_lock=shared)
    r2 = LeaderElector("api-2", lease_lock=shared)

    assert await r1.try_acquire() is True
    assert await r2.try_acquire() is False
    tok1 = r1.status().fencing_token
    assert r1.fence_check(tok1) is True
    assert r2.fence_check(tok1) is False

    await r1.release()
    assert await r2.try_acquire() is True
    tok2 = r2.status().fencing_token
    assert tok2 > tok1
    assert r1.fence_check(tok2) is False
    assert r2.fence_check(tok2) is True
