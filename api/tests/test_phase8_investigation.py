"""Tests for Phase 8 investigation: graph caps/hubs, passive DNS, time-travel, ATT&CK, XSS."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavioral.beaconing import BeaconingDetector
from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.detection.base import BoundedDetectionState
from app.investigation.correlator import (
    correlate_alerts_in_memory,
    load_mitre_map,
    sanitize_note_text,
    validate_mitre_map,
)
from app.investigation.graph import build_graph_neighbors
from app.investigation.passive_dns import (
    get_domain_passive_history,
    get_reverse_ip_history,
    get_time_travel_snapshot,
    upsert_passive_dns_batch,
)
from app.main import create_app
from app.models import Alert, DnsEvent


def test_mitre_map_validates_against_pinned_data() -> None:
    """Every detector mapping resolves cleanly to the pinned MITRE ATT&CK JSON."""
    mmap = load_mitre_map("mitre_map.yaml")
    assert validate_mitre_map(mmap) == []
    assert validate_mitre_map({"bad_det": ["T9999.999"]}) == ["bad_det:T9999.999"]


def test_xss_sanitizer_escapes_untrusted_notes_and_txt() -> None:
    """Sanitizer neutralizes script tags, event handlers, and quotes."""
    payload = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
    safe = sanitize_note_text(payload)
    assert "<script>" not in safe
    assert "<img" not in safe
    assert "&lt;script&gt;" in safe


def test_beaconing_timing_only_severity_capped_low() -> None:
    """Timing-only beaconing alerts are capped <= 39 until corroborated."""
    det = BeaconingDetector({"min_queries": 6, "min_duration_seconds": 10.0, "severity": 95})
    state = BoundedDetectionState()
    base = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
    hits = []
    for i in range(8):
        hits = det.analyze(
            {
                "event_id": f"b-{i}",
                "timestamp": base + timedelta(seconds=i * 10),
                "client_ip": "10.0.0.5",
                "qname_norm": "beacon-only.invalid",
                "packet_size": 90,
            },
            state,
        )
    assert hits
    assert hits[0].severity <= 39


def test_correlator_hub_penalty_and_escalation() -> None:
    """Correlator groups multi-stage chain, escalates beaconing, avoids hub false merges."""
    base = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
    alerts = [
        Alert(
            id=1,
            detector="typosquat_homograph",
            detector_id="typosquat_homograph",
            severity=65,
            title="Typosquat",
            client_ip="10.0.0.10",
            domain="paypa1.invalid",
            first_seen=base,
            last_seen=base,
        ),
        Alert(
            id=2,
            detector="c2_beaconing",
            detector_id="c2_beaconing",
            severity=35,
            title="Beacon",
            client_ip="10.0.0.10",
            domain="c2.paypa1.invalid",
            first_seen=base + timedelta(minutes=2),
            last_seen=base + timedelta(minutes=5),
        ),
        Alert(
            id=3,
            detector="suspicious_tld",
            detector_id="suspicious_tld",
            severity=40,
            title="Hub decoy 1",
            client_ip="10.0.0.50",
            domain="google.com",
            first_seen=base,
            last_seen=base,
        ),
        Alert(
            id=4,
            detector="suspicious_tld",
            detector_id="suspicious_tld",
            severity=40,
            title="Hub decoy 2",
            client_ip="10.0.0.51",
            domain="google.com",
            first_seen=base + timedelta(minutes=1),
            last_seen=base + timedelta(minutes=1),
        ),
    ]
    incs = correlate_alerts_in_memory(alerts)
    assert len(incs) == 1
    assert set(incs[0]["finding_ids"]) == {1, 2}
    assert incs[0]["severity"] >= 80
    assert "T1071.004" in incs[0]["mitre_techniques"]


@pytest.mark.asyncio
async def test_passive_dns_graph_time_travel_and_api(tmp_path: Path) -> None:
    """Test idempotent passive-DNS upsert, reverse IP, graph caps/hubs, retention, & API."""
    db_path = tmp_path / "p8.db"
    settings = Settings(database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}")
    engine, sessionmaker = create_engine_and_sessionmaker(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    now = datetime.now(UTC)
    async with sessionmaker() as s:
        evs = [
            {
                "qname_norm": "api.bad.invalid",
                "timestamp": now,
                "sensor_id": "s1",
                "answers": [{"rtype": "A", "value": "203.0.113.7"}],
            },
            {
                "qname_norm": "api.bad.invalid",
                "timestamp": now + timedelta(seconds=30),
                "sensor_id": "s1",
                "answers": [{"rtype": "A", "value": "203.0.113.7"}],
            },
        ]
        await upsert_passive_dns_batch(s, evs)
        await upsert_passive_dns_batch(s, evs)  # idempotent second batch

        hist = await get_domain_passive_history(s, "api.bad.invalid")
        assert len(hist) == 1 and hist[0]["count"] == 4
        rev = await get_reverse_ip_history(s, "203.0.113.7")
        assert len(rev) == 1 and rev[0]["rrname"] == "api.bad.invalid"

        s.add_all(
            [
                DnsEvent(
                    event_id="g-1",
                    timestamp=now,
                    client_ip="10.0.0.10",
                    qname="api.bad.invalid",
                    qname_raw="api.bad.invalid",
                    qname_norm="api.bad.invalid",
                    qtype="A",
                    rcode="NOERROR",
                    answers=[{"rtype": "A", "value": "203.0.113.7"}],
                ),
                DnsEvent(
                    event_id="g-hub",
                    timestamp=now,
                    client_ip="10.0.0.10",
                    qname="google.com",
                    qname_raw="google.com",
                    qname_norm="google.com",
                    qtype="A",
                    rcode="NOERROR",
                    answers=[{"rtype": "A", "value": "8.8.8.8"}],
                ),
                Alert(
                    detector="ml_dga",
                    detector_id="ml_dga",
                    severity=75,
                    title="DGA",
                    client_ip="10.0.0.10",
                    domain="api.bad.invalid",
                    first_seen=now,
                    last_seen=now,
                ),
                Alert(
                    detector="c2_beaconing",
                    detector_id="c2_beaconing",
                    severity=35,
                    title="Beacon",
                    client_ip="10.0.0.10",
                    domain="api.bad.invalid",
                    first_seen=now,
                    last_seen=now,
                ),
            ]
        )
        await s.commit()

        g_no_hubs = await build_graph_neighbors(s, hide_hubs=True, max_nodes=2, max_edges=2)
        assert all(n["label"] != "google.com" for n in g_no_hubs["nodes"])
        assert g_no_hubs["truncated"] is True

        snap_old = await get_time_travel_snapshot(
            s, at_time=now - timedelta(days=90), retention_events_days=30
        )
        assert snap_old["outside_retention"] is True

    app = create_app(settings=settings)

    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with sessionmaker() as sess:
            yield sess

    app.dependency_overrides[get_db] = override_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_mitre = await client.get("/api/v1/investigation/mitre")
        assert r_mitre.status_code == 200
        assert r_mitre.json()["unknown_ids"] == []

        r_corr = await client.post("/api/v1/investigation/incidents/correlate")
        assert r_corr.status_code == 200
        assert r_corr.json()["incident_count"] == 1
        inc_id = r_corr.json()["incidents"][0]["id"]

        r_note = await client.post(
            "/api/v1/investigation/notes",
            json={
                "target_type": "incident",
                "target_id": inc_id,
                "author": "analyst",
                "body": "<script>alert(1)</script> investigated",
                "tags": ["triaged"],
            },
        )
        assert r_note.status_code == 201
        assert "<script>" not in r_note.json()["body_sanitized"]

        r_pdns = await client.get("/api/v1/investigation/passive-dns/domain/api.bad.invalid")
        assert r_pdns.status_code == 200 and len(r_pdns.json()) == 1

        r_graph = await client.get("/api/v1/investigation/graph/neighbors")
        assert r_graph.status_code == 200 and len(r_graph.json()["edges"]) >= 1

        r_tt = await client.get(
            "/api/v1/investigation/time-travel",
            params={"at": now.isoformat()},
        )
        assert r_tt.status_code == 200 and r_tt.json()["outside_retention"] is False

    await engine.dispose()
