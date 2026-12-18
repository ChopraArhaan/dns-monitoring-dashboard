"""Tests for Phase 3 APIs: SSE stream, overview analytics, search, export, and saved views."""

import csv
import io
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app
from app.models import DnsEvent
from app.services.stream import StreamBroadcaster, StreamFilter


@pytest.fixture
async def seeded_client() -> AsyncGenerator[AsyncClient, None]:
    """AsyncClient backed by an in-memory DB seeded with sample DNS events."""
    engine, session_factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    now = datetime.now(UTC)
    async with session_factory() as session:
        session.add_all(
            [
                DnsEvent(
                    event_id="p3-1",
                    timestamp=now - timedelta(minutes=2),
                    client_ip="192.168.1.10",
                    qname="api.github.com",
                    qname_raw="api.github.com",
                    qname_norm="api.github.com",
                    qtype="A",
                    rcode="NOERROR",
                    latency_ms=12.5,
                    answers=[{"rtype": "A", "value": "140.82.121.6", "ttl": 60}],
                ),
                DnsEvent(
                    event_id="p3-2",
                    timestamp=now - timedelta(minutes=1),
                    client_ip="192.168.1.20",
                    qname="missing.example.org",
                    qname_raw="missing.example.org",
                    qname_norm="missing.example.org",
                    qtype="AAAA",
                    rcode="NXDOMAIN",
                    latency_ms=42.0,
                    answers=[],
                ),
                DnsEvent(
                    event_id="p3-3",
                    timestamp=now - timedelta(seconds=30),
                    client_ip="192.168.1.10",
                    qname="docs.github.com",
                    qname_raw="docs.github.com",
                    qname_norm="docs.github.com",
                    qtype="TXT",
                    rcode="NOERROR",
                    latency_ms=8.0,
                    answers=[{"rtype": "TXT", "value": "v=spf1", "ttl": 300}],
                ),
            ]
        )
        await session.commit()

    app = create_app(Settings(api_env="test"))

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client

    await engine.dispose()


def test_stream_broadcaster_resume_and_overflow() -> None:
    """StreamBroadcaster supports filtering, Last-Event-ID resume, and overflow tracking."""
    b = StreamBroadcaster(history_size=50, client_queue_maxsize=2)
    b.publish(
        [
            {
                "event_id": "s1",
                "client_ip": "10.0.0.1",
                "qname_norm": "a.com",
                "qtype": "A",
                "rcode": "NOERROR",
            },
            {
                "event_id": "s2",
                "client_ip": "10.0.0.2",
                "qname_norm": "b.org",
                "qtype": "TXT",
                "rcode": "NXDOMAIN",
            },
        ]
    )
    sub = b.subscribe(filters=StreamFilter(rcode="NXDOMAIN"), last_event_id=1)
    assert sub.queue.qsize() == 1
    ev = sub.queue.get_nowait()
    assert ev["event_id"] == "s2"

    # Trigger overflow on bounded queue (maxsize=2)
    b.publish(
        [
            {
                "event_id": "s3",
                "client_ip": "10.0.0.2",
                "qname_norm": "c.org",
                "qtype": "TXT",
                "rcode": "NXDOMAIN",
            },
            {
                "event_id": "s4",
                "client_ip": "10.0.0.2",
                "qname_norm": "d.org",
                "qtype": "TXT",
                "rcode": "NXDOMAIN",
            },
            {
                "event_id": "s5",
                "client_ip": "10.0.0.2",
                "qname_norm": "e.org",
                "qtype": "TXT",
                "rcode": "NXDOMAIN",
            },
        ]
    )
    assert sub.dropped == 1
    b.unsubscribe(sub)
    assert b.subscriber_count == 0


@pytest.mark.asyncio
async def test_overview_analytics_endpoint(seeded_client: AsyncClient) -> None:
    """GET /api/v1/analytics/overview returns KPIs, rollup series, and honest geo empty state."""
    resp = await seeded_client.get("/api/v1/analytics/overview?range=1h&interval=1m")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_queries"] == 3
    assert data["unique_clients"] == 2
    assert data["unique_domains"] == 3
    assert data["nxdomain_count"] == 1
    assert data["geo_available"] is False
    assert data["geo_asn"] == []
    assert len(data["series"]) >= 1
    assert data["top_domains"][0]["count"] >= 1


@pytest.mark.asyncio
async def test_search_detail_and_export(seeded_client: AsyncClient) -> None:
    """Search, detail, and CSV/JSON export endpoints enforce filters and caps."""
    # Prefix search
    r_prefix = await seeded_client.get("/api/v1/events/search?domain=api.git&domain_match=prefix")
    assert r_prefix.status_code == 200
    assert r_prefix.json()["total"] == 1

    # Safe pattern search (end anchor)
    r_regex = await seeded_client.get("/api/v1/events/search?domain=github.com$&domain_match=regex")
    assert r_regex.status_code == 200
    assert r_regex.json()["total"] == 2

    # Invalid regex rejected
    r_bad_rx = await seeded_client.get("/api/v1/events/search?domain=[unclosed&domain_match=regex")
    assert r_bad_rx.status_code == 400

    # Window > 30 days rejected
    old_start = (datetime.now(UTC) - timedelta(days=45)).isoformat()
    r_bad_win = await seeded_client.get("/api/v1/events/search", params={"start_time": old_start})
    assert r_bad_win.status_code == 400

    # Single event detail
    r_det = await seeded_client.get("/api/v1/events/p3-1")
    assert r_det.status_code == 200
    assert r_det.json()["qname_norm"] == "api.github.com"

    r_404 = await seeded_client.get("/api/v1/events/does-not-exist")
    assert r_404.status_code == 404

    # CSV export + formula injection neutralization
    r_csv = await seeded_client.get("/api/v1/events/export?format=csv&qtype=TXT")
    assert r_csv.status_code == 200
    assert r_csv.headers["X-Export-Truncated"] == "false"
    csv_rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert len(csv_rows) == 1
    assert csv_rows[0]["qname_norm"] == "docs.github.com"

    from app.routers.events import sanitize_csv_cell

    assert sanitize_csv_cell("=CMD('calc')") == "'=CMD('calc')"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-1+1") == "'-1+1"
    assert sanitize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert sanitize_csv_cell("\t123") == "'\t123"
    assert sanitize_csv_cell("\r123") == "'\r123"
    assert sanitize_csv_cell("normal.example.com") == "normal.example.com"

    # JSON export
    r_json = await seeded_client.get("/api/v1/events/export?format=json")
    assert r_json.status_code == 200
    assert '"truncated": false' in r_json.text


@pytest.mark.asyncio
async def test_saved_views_crud(seeded_client: AsyncClient) -> None:
    """Saved views CRUD creates, prevents duplicates, lists, and deletes."""
    r_create = await seeded_client.post(
        "/api/v1/views",
        json={"name": "NXDOMAIN Hunt", "description": "Failures", "filters": {"rcode": "NXDOMAIN"}},
    )
    assert r_create.status_code == 201
    view_id = r_create.json()["id"]

    r_dup = await seeded_client.post("/api/v1/views", json={"name": "NXDOMAIN Hunt", "filters": {}})
    assert r_dup.status_code == 409

    r_list = await seeded_client.get("/api/v1/views")
    assert r_list.status_code == 200
    assert len(r_list.json()) == 1

    r_del = await seeded_client.delete(f"/api/v1/views/{view_id}")
    assert r_del.status_code == 204
