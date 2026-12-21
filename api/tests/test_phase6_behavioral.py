"""Tests for Phase 6 behavioral profiling, Bloom filters, beaconing, and Devices API."""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavioral.beaconing import BeaconingDetector, interval_histogram
from app.behavioral.bloom import CompactBloomFilter, resolve_device_identity
from app.behavioral.profiler import (
    backfill_profiles_from_events,
    compute_device_diff,
    update_device_profile,
)
from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.detection.base import BoundedDetectionState
from app.main import create_app
from app.models import DnsEvent


def test_bloom_filter_and_pseudonymized_identity() -> None:
    """Compact Bloom filter round-trips via base64 and identity supports HMAC hashing."""
    bf = CompactBloomFilter()
    bf.add("github.com")
    bf.add("example.com")
    restored = CompactBloomFilter.from_b64(bf.to_b64())
    assert restored.contains("github.com") is True
    assert restored.contains("example.com") is True
    assert restored.estimated_fpr(500) < 0.05

    key_ip, src_ip, pseudo_ip = resolve_device_identity(client_ip="192.168.1.10")
    assert (key_ip, src_ip, pseudo_ip) == ("192.168.1.10", "ip", False)

    key_hash, src_mac, pseudo_mac = resolve_device_identity(
        client_ip="192.168.1.10",
        mac="AA:BB:CC:DD:EE:FF",
        pseudonymize_secret="test-secret",  # noqa: S106
    )
    assert key_hash.startswith("dev-")
    assert src_mac == "mac"
    assert pseudo_mac is True


def test_beaconing_detector_jitter_and_benign_allowlist() -> None:
    """Detects periodic beacon with jitter and ignores NTP/benign periodic domains."""
    state = BoundedDetectionState()
    det = BeaconingDetector({"min_queries": 6, "min_duration_seconds": 15.0, "max_cv": 0.35})
    now = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)

    # Benign NTP should never alert
    for i in range(8):
        assert (
            det.analyze(
                {
                    "event_id": f"ntp-{i}",
                    "timestamp": now + timedelta(seconds=i * 10),
                    "client_ip": "10.0.0.1",
                    "qname_norm": "pool.ntp.org",
                    "packet_size": 76,
                },
                state,
            )
            == []
        )

    # Synthetic C2 beacon ~10s with slight jitter
    offsets = [0, 10.5, 19.8, 30.2, 41.0, 50.1]
    hits = []
    for i, off in enumerate(offsets):
        hits = det.analyze(
            {
                "event_id": f"bcn-{i}",
                "timestamp": now + timedelta(seconds=off),
                "client_ip": "10.0.0.99",
                "qname_norm": "c2-beacon.example.invalid",
                "packet_size": 92,
            },
            state,
        )
    assert len(hits) == 1
    assert hits[0].features["interval_cv"] < 0.35
    assert len(interval_histogram([10.5, 9.3, 10.4, 10.8, 9.1])) >= 1


@pytest.mark.asyncio
async def test_device_profiler_poisoning_protection_diff_and_api() -> None:
    """Profiler learns -> ready, blocks poisoned events, diffs, and supports full Devices API."""
    engine, session_factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    now = datetime.now(UTC)
    async with session_factory() as session:
        for i in range(5):
            session.add(
                DnsEvent(
                    event_id=f"bf-{i}",
                    timestamp=now - timedelta(minutes=10 - i),
                    client_ip="192.168.1.50",
                    qname="github.com",
                    qname_raw="github.com",
                    qname_norm="github.com",
                    qtype="A",
                    rcode="NOERROR",
                )
            )
        await session.commit()

        count = await backfill_profiles_from_events(session, lookback_days=7, learning_min_events=5)
        assert count == 5

        # Poisoning event should not increment event_count
        dev = await update_device_profile(
            session,
            event={
                "client_ip": "192.168.1.50",
                "timestamp": now,
                "qname_norm": "evil-poison.invalid",
                "qtype": "TXT",
            },
            has_high_sev_alert=True,
        )
        assert dev.event_count == 5
        assert dev.profile_status == "ready"

        diff = compute_device_diff(
            dev,
            [
                DnsEvent(
                    event_id="new-1",
                    timestamp=now,
                    client_ip="192.168.1.50",
                    qname="brandnew.xyz",
                    qname_raw="brandnew.xyz",
                    qname_norm="brandnew.xyz",
                    qtype="TXT",
                    rcode="NOERROR",
                )
            ],
        )
        assert "brandnew.xyz" in diff["new_domains"]
        assert "xyz" in diff["new_tlds"]
        assert "TXT" in diff["new_qtypes"]
        await session.commit()

    app = create_app(Settings(api_env="test"))

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_list = await client.get("/api/v1/devices")
        assert r_list.status_code == 200
        assert len(r_list.json()) == 1

        r_patch = await client.patch(
            "/api/v1/devices/192.168.1.50",
            json={"display_name": "Workstation-A", "peer_group": "workstation"},
        )
        assert r_patch.status_code == 200
        assert r_patch.json()["display_name"] == "Workstation-A"

        r_exp = await client.post(
            "/api/v1/devices/192.168.1.50/expected",
            json={"domain": "ci.internal", "note": "Build agent"},
        )
        assert r_exp.status_code == 200
        assert len(r_exp.json()["expected_behaviors"]) == 1

        r_reset = await client.post("/api/v1/devices/192.168.1.50/reset")
        assert r_reset.status_code == 200
        assert r_reset.json()["profile_status"] == "learning"
        assert r_reset.json()["reset_count"] == 1

        r_del = await client.delete("/api/v1/devices/192.168.1.50")
        assert r_del.status_code == 200
        assert r_del.json()["deleted_device"] == "192.168.1.50"

    await engine.dispose()
