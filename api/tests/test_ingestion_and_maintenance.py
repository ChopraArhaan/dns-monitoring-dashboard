"""Tests for async ingestion, API key auth, deduplication, backpressure, metrics, and rollups."""

import gzip
import json
from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker
from app.main import create_app
from app.models import Alert, Client, DnsEvent, DnsRollup1h, DnsRollup1m
from app.services.ingestion import IngestionService
from app.services.maintenance import MaintenanceScheduler, compute_rollups, enforce_retention


def _sample_event(
    idx: int, *, rcode: str = "NOERROR", latency_ms: float = 12.0
) -> dict[str, object]:
    ts = (datetime.now(UTC) - timedelta(seconds=10 - idx)).isoformat()
    return {
        "event_id": f"evt-idempotent-{idx:04d}",
        "timestamp": ts,
        "client_ip": f"192.168.1.{10 + (idx % 3)}",
        "client_port": 40000 + idx,
        "server_ip": "8.8.8.8",
        "server_port": 53,
        "qname": f"host{idx}.example.com",
        "qname_raw": f"HOST{idx}.Example.COM.",
        "qname_norm": f"host{idx}.example.com",
        "qtype": "A",
        "rcode": rcode,
        "txid": 1000 + idx,
        "protocol": "UDP",
        "latency_ms": latency_ms,
        "answers": [{"rtype": "A", "value": "93.184.216.34", "ttl": 300}],
        "flags": {"qr": True, "rd": True},
        "packet_size": 78,
        "ttl_min": 300,
        "status": "paired",
        "sensor_id": "test-sensor",
    }


@pytest.mark.asyncio
async def test_ingest_auth_required() -> None:
    """Requests without valid X-API-Key return 401."""
    app = create_app(Settings(api_env="test", api_ingest_key="valid-key"))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post("/api/v1/ingest/events", json=[_sample_event(1)])
        assert resp.status_code == 401


@pytest.mark.asyncio
async def test_ingest_gzip_ndjson_dedup_and_metrics() -> None:
    """Gzipped NDJSON ingestion flushes to DB, deduplicates replays, and updates metrics."""
    engine, session_factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    settings = Settings(api_env="test", api_ingest_key="valid-key", ingest_batch_size=10)
    app = create_app(settings)
    service = IngestionService(
        session_factory=session_factory,
        queue_maxsize=100,
        batch_size=10,
        flush_interval_s=0.1,
    )
    app.state.ingestion_service = service

    events = [
        _sample_event(i, rcode="NXDOMAIN" if i == 0 else "NOERROR", latency_ms=10.0 + i)
        for i in range(5)
    ]
    ndjson_gz = gzip.compress(("\n".join(json.dumps(e) for e in events) + "\n").encode("utf-8"))

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        r1 = await client.post(
            "/api/v1/ingest/events",
            content=ndjson_gz,
            headers={
                "X-API-Key": "valid-key",
                "Content-Type": "application/x-ndjson",
                "Content-Encoding": "gzip",
            },
        )
        assert r1.status_code == 202
        assert r1.json()["accepted"] == 5

        inserted = await service.flush_once()
        assert inserted == 5

        # Replay exact same batch -> deduplicated (0 new rows)
        r2 = await client.post(
            "/api/v1/ingest/events",
            json=events,
            headers={"X-API-Key": "valid-key"},
        )
        assert r2.status_code == 202
        inserted_dup = await service.flush_once()
        assert inserted_dup == 0

        status_resp = await client.get("/api/pipeline/status")
        assert status_resp.status_code == 200
        status_json = status_resp.json()
        assert status_json["received"] == 10
        assert status_json["inserted"] == 5
        assert status_json["deduplicated"] == 5

        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "dns_events_inserted_total 5" in metrics_resp.text

    async with session_factory() as session:
        db_events = (await session.execute(select(DnsEvent))).scalars().all()
        db_clients = (await session.execute(select(Client))).scalars().all()
        assert len(db_events) == 5
        assert len(db_clients) == 3

    await engine.dispose()


@pytest.mark.asyncio
async def test_ingest_backpressure_drop_counter() -> None:
    """Bounded queue drops events when full and reports dropped count."""
    _, session_factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    app = create_app(Settings(api_env="test", api_ingest_key="valid-key"))
    app.state.ingestion_service = IngestionService(
        session_factory=session_factory,
        queue_maxsize=2,
        batch_size=10,
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post(
            "/api/v1/ingest/events",
            json=[_sample_event(i) for i in range(4)],
            headers={"X-API-Key": "valid-key"},
        )
        assert resp.status_code == 202
        data = resp.json()
        assert data["accepted"] == 2
        assert data["dropped"] == 2


@pytest.mark.asyncio
async def test_rollups_and_retention(db_session: AsyncSession) -> None:
    """Rollup aggregation and retention enforcement work on stored events."""
    now = datetime.now(UTC)
    bucket_base = (now - timedelta(minutes=2)).replace(second=0, microsecond=0)
    db_session.add_all(
        [
            DnsEvent(
                event_id="r-1",
                timestamp=bucket_base + timedelta(seconds=10),
                client_ip="10.0.0.1",
                qname="a.com",
                qname_raw="a.com",
                qname_norm="a.com",
                qtype="A",
                rcode="NOERROR",
                latency_ms=10.0,
            ),
            DnsEvent(
                event_id="r-2",
                timestamp=bucket_base + timedelta(seconds=20),
                client_ip="10.0.0.1",
                qname="b.com",
                qname_raw="b.com",
                qname_norm="b.com",
                qtype="A",
                rcode="NXDOMAIN",
                latency_ms=30.0,
            ),
            DnsEvent(
                event_id="r-old",
                timestamp=now - timedelta(days=45),
                client_ip="10.0.0.2",
                qname="old.com",
                qname_raw="old.com",
                qname_norm="old.com",
                qtype="A",
                rcode="NOERROR",
                latency_ms=5.0,
            ),
        ]
    )
    db_session.add(
        Alert(
            created_at=now - timedelta(days=100),
            detector="test",
            severity=50,
            title="old alert",
            reasons=[],
            features={},
        )
    )
    await db_session.commit()

    written_1m = await compute_rollups(db_session, granularity="1m", lookback_minutes=10)
    written_1h = await compute_rollups(db_session, granularity="1h", lookback_minutes=10)
    assert written_1m >= 1
    assert written_1h >= 1

    r1m = (await db_session.execute(select(DnsRollup1m))).scalars().all()
    r1h = (await db_session.execute(select(DnsRollup1h))).scalars().all()
    assert r1m[0].event_count == 2
    assert r1m[0].nxdomain_count == 1
    assert r1h[0].p95_latency_ms is not None

    ret = await enforce_retention(db_session, events_days=30, alerts_days=90, rollups_days=180)
    assert ret["deleted_events"] == 1
    assert ret["deleted_alerts"] == 1


@pytest.mark.asyncio
async def test_idempotency_across_daily_partitions_and_scheduler() -> None:
    """Events spanning different daily timestamps deduplicate cleanly and scheduler runs."""
    engine, session_factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    svc = IngestionService(session_factory=session_factory, queue_maxsize=50, batch_size=10)
    day1 = datetime.now(UTC) - timedelta(days=1)
    day2 = datetime.now(UTC)
    ev1 = {
        "event_id": "cross-day-1",
        "timestamp": day1,
        "client_ip": "10.0.0.10",
        "qname": "day1.example.com",
        "qname_raw": "day1.example.com",
        "qname_norm": "day1.example.com",
        "qtype": "A",
        "rcode": "NOERROR",
        "protocol": "UDP",
        "latency_ms": 11.0,
        "status": "paired",
        "sensor_id": "test",
    }
    ev2 = {
        **ev1,
        "event_id": "cross-day-2",
        "timestamp": day2,
        "qname": "day2.example.com",
        "qname_raw": "day2.example.com",
        "qname_norm": "day2.example.com",
    }

    svc.enqueue_batch([ev1, ev2])
    assert await svc.flush_once() == 2

    # Replay same events across both days -> 0 inserted, 2 deduplicated
    svc.enqueue_batch([ev1, ev2])
    assert await svc.flush_once() == 0
    assert svc.metrics.deduplicated == 2

    scheduler = MaintenanceScheduler(session_factory=session_factory, interval_s=60.0)
    await scheduler.run_once()
    assert scheduler.runs == 1

    await engine.dispose()
