"""Phase 11 tests: retention dry-run, GDPR subject export/delete, and key rotation."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.provider import decrypt_secret
from app.core.config import Settings
from app.core.security import encrypt_secret
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app
from app.models import Alert, Device, DnsEvent, Incident, NotificationChannel


@pytest.mark.asyncio
async def test_retention_dry_run_subject_export_delete_and_key_rotation(tmp_path: Path) -> None:
    """Verify GDPR export/delete cascades cleanly and key rotation re-encrypts secrets."""
    db_path = tmp_path / "priv.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        admin_token="adm-priv-secret-1234",  # noqa: S106
        notification_encryption_key="old-envelope-key-123456",  # noqa: S106
    )
    engine, sessionmaker = create_engine_and_sessionmaker(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessionmaker() as s:
        s.add(
            DnsEvent(
                event_id="ev-gdpr-1",
                client_ip="10.99.0.1",
                qname="x.example",
                qname_norm="x.example",
                qtype="A",
                rcode="NOERROR",
                protocol="UDP",
                status="ok",
                sensor_id="s1",
            )
        )
        s.add(
            Alert(
                detector="ml_dga",
                detector_id="ml_dga",
                severity=70,
                confidence=0.9,
                status="new",
                title="GDPR test",
                client_ip="10.99.0.1",
                domain="x.example",
            )
        )
        s.add(Incident(title="Inc GDPR", status="open", severity=70, primary_client="10.99.0.1"))
        s.add(Device(device_key="10.99.0.1", display_name="target-laptop"))
        s.add(
            NotificationChannel(
                name="rot-ch",
                channel_type="webhook",
                secret_encrypted=encrypt_secret("webhook-super-secret", "old-envelope-key-123456"),
                secret_last4="cret",  # noqa: S106
            )
        )
        await s.commit()

    app = create_app(settings=settings)

    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with sessionmaker() as sess:
            yield sess

    app.dependency_overrides[get_db] = override_db
    adm = {"Authorization": "Bearer adm-priv-secret-1234"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Retention dry-run
        r_ret = await client.post("/api/v1/privacy/retention/dry-run", headers=adm, json={})
        assert r_ret.status_code == 200 and r_ret.json()["dry_run"] is True

        # Export subject data
        r_exp = await client.get("/api/v1/privacy/subject/export?client_ip=10.99.0.1", headers=adm)
        assert r_exp.status_code == 200
        assert len(r_exp.json()["events"]) == 1
        assert len(r_exp.json()["alerts"]) == 1

        # Delete subject data -> verify ALL rows removed
        r_del = await client.delete("/api/v1/privacy/subject?client_ip=10.99.0.1", headers=adm)
        assert r_del.status_code == 200
        assert r_del.json()["deleted"]["dns_events"] == 1
        assert r_del.json()["deleted"]["alerts"] == 1
        assert r_del.json()["deleted"]["devices"] == 1

        async with sessionmaker() as s:
            cnt_ev = int((await s.execute(select(func.count(DnsEvent.id)))).scalar_one() or 0)
            cnt_al = int((await s.execute(select(func.count(Alert.id)))).scalar_one() or 0)
            assert cnt_ev == 0 and cnt_al == 0

        # Envelope key rotation
        r_rot = await client.post(
            "/api/v1/privacy/keys/rotate",
            headers=adm,
            json={
                "old_key": "old-envelope-key-123456",
                "new_key": "new-envelope-key-987654",
            },
        )
        assert r_rot.status_code == 200
        assert r_rot.json()["counts"]["notification_channels"] == 1

        async with sessionmaker() as s:
            ch = (await s.execute(select(NotificationChannel))).scalar_one()
            assert decrypt_secret(ch.secret_encrypted, "new-envelope-key-987654") == (
                "webhook-super-secret"
            )

    await engine.dispose()
