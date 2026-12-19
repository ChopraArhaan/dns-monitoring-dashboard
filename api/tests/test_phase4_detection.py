"""Tests for Phase 4 Detection Engine v1, rules, dedup, allowlist, blocklist, and Alerts API."""

import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.detection.base import BoundedDetectionState
from app.detection.detectors import (
    BlocklistMatchDetector,
    EntropyNgramDetector,
    LongLabelDepthDetector,
    NxdomainBurstDetector,
    QueryRateSpikeDetector,
    RecordAbuseDetector,
    SuspiciousTldDetector,
)
from app.detection.registry import DetectorRegistry
from app.detection.scoring import char_ngram_score, shannon_entropy
from app.detection.worker import DetectionWorker
from app.main import create_app
from app.models import Alert


def test_entropy_and_ngram_scoring() -> None:
    """Reusable scoring distinguishes natural words from random/hex strings."""
    assert shannon_entropy("google") < shannon_entropy("x9k2m7q4p8z1v3n6")
    assert char_ngram_score("google") < char_ngram_score("x9k2m7q4p8z1v3n6")
    assert char_ngram_score("a1b2c3d4e5f6") > 0.5


def test_individual_detectors() -> None:
    """All 7 v1 detectors fire with explainable reasons and features."""
    state = BoundedDetectionState()
    now = datetime.now(UTC)

    # 1. NXDOMAIN burst
    nx = NxdomainBurstDetector({"window_seconds": 60, "threshold": 3, "severity": 70})
    for i in range(3):
        res = nx.analyze(
            {
                "event_id": f"nx-{i}",
                "timestamp": now + timedelta(seconds=i),
                "client_ip": "10.0.0.5",
                "qname_norm": f"bad{i}.example.invalid",
                "rcode": "NXDOMAIN",
            },
            state,
        )
    assert len(res) == 1
    assert res[0].features["nxdomain_count"] == 3

    # 2. Query rate spike
    spike = QueryRateSpikeDetector(
        {"window_seconds": 60, "min_queries": 5, "spike_multiplier": 1.2, "severity": 65}
    )
    spike_findings = []
    for i in range(6):
        spike_findings = spike.analyze(
            {
                "event_id": f"sp-{i}",
                "timestamp": now + timedelta(seconds=i),
                "client_ip": "10.0.0.6",
                "qname_norm": "example.com",
            },
            state,
        )
    assert len(spike_findings) == 1

    # 3. Suspicious TLD
    tld = SuspiciousTldDetector({"tlds": ["top", "xyz"], "severity": 55})
    assert (
        len(tld.analyze({"event_id": "t1", "client_ip": "10.0.0.1", "qname_norm": "c2.top"}, state))
        == 1
    )
    assert (
        tld.analyze({"event_id": "t2", "client_ip": "10.0.0.1", "qname_norm": "github.com"}, state)
        == []
    )

    # 4. Long label & subdomain depth
    ld = LongLabelDepthDetector({"max_label_length": 20, "max_subdomain_depth": 4, "severity": 68})
    assert (
        len(
            ld.analyze(
                {"event_id": "l1", "client_ip": "10.0.0.1", "qname_norm": "a.b.c.d.e.com"}, state
            )
        )
        == 1
    )

    # 5. Record abuse
    ra = RecordAbuseDetector(
        {"window_seconds": 60, "threshold": 2, "record_types": ["TXT", "ANY"], "severity": 62}
    )
    ra.analyze(
        {
            "event_id": "r1",
            "timestamp": now,
            "client_ip": "10.0.0.7",
            "qtype": "TXT",
            "qname_norm": "t.com",
        },
        state,
    )
    assert (
        len(
            ra.analyze(
                {
                    "event_id": "r2",
                    "timestamp": now,
                    "client_ip": "10.0.0.7",
                    "qtype": "TXT",
                    "qname_norm": "t.com",
                },
                state,
            )
        )
        == 1
    )

    # 6. Blocklist match (including parent domain match)
    bl = BlocklistMatchDetector({"severity": 90}, blocklist_domains={"evil.example": "test-feed"})
    bl_hits = bl.analyze(
        {"event_id": "b1", "client_ip": "10.0.0.1", "qname_norm": "sub.evil.example"}, state
    )
    assert len(bl_hits) == 1
    assert bl_hits[0].features["source"] == "test-feed"

    # 7. Entropy & n-gram
    en = EntropyNgramDetector(
        {"min_label_length": 12, "entropy_threshold": 3.5, "ngram_threshold": 0.55}
    )
    assert (
        len(
            en.analyze(
                {"event_id": "e1", "client_ip": "10.0.0.1", "qname_norm": "x9k2m7q4p8z1v3n6.com"},
                state,
            )
        )
        == 1
    )


def test_corpus_precision_and_recall() -> None:
    """Evaluate v1 lexical/TLD detectors on labeled domain corpus."""
    corpus_path = Path(__file__).resolve().parent / "fixtures" / "domain_corpus.json"
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    registry = DetectorRegistry(config_path="detection_rules.yaml")

    tp = fp = tn = fn = 0
    for dom in corpus["benign"]:
        hits = registry.evaluate_event(
            {
                "event_id": f"b-{dom}",
                "client_ip": "10.0.0.2",
                "qname_norm": dom,
                "qtype": "A",
                "rcode": "NOERROR",
            }
        )
        if hits:
            fp += 1
        else:
            tn += 1

    for dom in corpus["suspicious"]:
        hits = registry.evaluate_event(
            {
                "event_id": f"s-{dom}",
                "client_ip": "10.0.0.2",
                "qname_norm": dom,
                "qtype": "A",
                "rcode": "NOERROR",
            }
        )
        if hits:
            tp += 1
        else:
            fn += 1

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    assert precision >= 0.90
    assert recall >= 0.90


@pytest.mark.asyncio
async def test_worker_dedup_cooldown_and_bad_event_resilience() -> None:
    """DetectionWorker deduplicates within cooldown and survives malformed events."""
    engine, session_factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    registry = DetectorRegistry(config_path="detection_rules.yaml")
    worker = DetectionWorker(session_factory=session_factory, registry=registry)

    # Bad event should not crash worker
    await worker.process_one("not-a-dict")  # type: ignore[arg-type]
    assert worker.metrics.errors == 1

    # Same suspicious domain twice -> 1 alert with occurrence_count == 2
    ev1 = {
        "event_id": "d1",
        "client_ip": "10.0.0.9",
        "qname_norm": "c2beacon.top",
        "qtype": "A",
        "rcode": "NOERROR",
    }
    ev2 = {
        "event_id": "d2",
        "client_ip": "10.0.0.9",
        "qname_norm": "c2beacon.top",
        "qtype": "A",
        "rcode": "NOERROR",
    }
    await worker.process_one(ev1)
    await worker.process_one(ev2)

    async with session_factory() as session:
        alerts = (await session.execute(select(Alert))).scalars().all()
        assert len(alerts) == 1
        assert alerts[0].occurrence_count == 2
        assert alerts[0].evidence_event_ids == ["d1", "d2"]

    await engine.dispose()


@pytest.mark.asyncio
async def test_alerts_api_workflow_allowlist_and_blocklist() -> None:
    """End-to-end Alerts triage, false-positive allowlisting, and blocklist import."""
    engine, session_factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    app = create_app(Settings(api_env="test"))
    registry = DetectorRegistry(config_path="detection_rules.yaml")
    worker = DetectionWorker(session_factory=session_factory, registry=registry)
    app.state.detector_registry = registry
    app.state.detection_worker = worker

    async def _override_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Import blocklist
        r_bl = await client.post(
            "/api/v1/blocklist/import",
            json={"source": "unit-feed", "content": "# comment\n0.0.0.0 malware-sim.example\n"},
        )
        assert r_bl.status_code == 200
        assert r_bl.json()["imported"] == 1

        # Process matching event -> creates alert
        await worker.process_one(
            {
                "event_id": "bl-1",
                "client_ip": "10.0.0.50",
                "qname_norm": "malware-sim.example",
                "qtype": "A",
                "rcode": "NOERROR",
            }
        )

        # List & summary
        r_list = await client.get("/api/v1/alerts?status=new")
        assert r_list.status_code == 200
        assert r_list.json()["total"] == 1
        alert_id = r_list.json()["items"][0]["id"]

        r_sum = await client.get("/api/v1/alerts/summary")
        assert r_sum.status_code == 200
        assert r_sum.json()["total_open"] == 1

        # Mark false_positive + add to allowlist
        r_fp = await client.patch(
            f"/api/v1/alerts/{alert_id}/status",
            json={"status": "false_positive", "updated_by": "arhaan", "add_to_allowlist": True},
        )
        assert r_fp.status_code == 200
        assert r_fp.json()["status"] == "false_positive"
        assert r_fp.json()["updated_by"] == "arhaan"
        assert registry.is_allowlisted("10.0.0.50", "malware-sim.example") is True

        # Detectors config & reload
        r_det = await client.get("/api/v1/detectors")
        assert r_det.status_code == 200
        assert len(r_det.json()) == 13

        r_patch = await client.patch("/api/v1/detectors/suspicious_tld", json={"enabled": False})
        assert r_patch.status_code == 200
        assert r_patch.json()["enabled"] is False

        r_reload = await client.post("/api/v1/detectors/reload")
        assert r_reload.status_code == 200

    await engine.dispose()
