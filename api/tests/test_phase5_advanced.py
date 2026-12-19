"""Tests for Phase 5 advanced threat detectors, PSL, ML DGA, and protected brands API."""

import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.detection.advanced_detectors import (
    DnsRebindingDetector,
    DnsSpoofingDetector,
    DnsTunnelingDetector,
    FastFluxDetector,
)
from app.detection.base import BoundedDetectionState
from app.detection.dga import MlDgaDetector
from app.detection.psl import registered_domain
from app.detection.registry import DetectorRegistry
from app.detection.typosquat import TyposquatHomographDetector, decode_idn, levenshtein
from app.detection.worker import DetectionWorker
from app.main import create_app


def test_psl_registered_domain() -> None:
    """Public Suffix List resolves multi-part TLDs and private suffixes correctly."""
    assert registered_domain("sub.example.co.uk") == "example.co.uk"
    assert registered_domain("a.b.company.com.au.") == "company.com.au"
    assert registered_domain("docs.chopra.github.io") == "chopra.github.io"
    assert registered_domain("api.github.com") == "github.com"
    assert registered_domain("") == ""


def test_dns_tunneling_and_benign_exceptions() -> None:
    """Tunneling detector flags high-entropy unique subdomains and ignores DKIM/reverse DNS."""
    state = BoundedDetectionState()
    det = DnsTunnelingDetector(
        {
            "window_seconds": 60,
            "min_queries": 5,
            "min_unique_subdomains": 5,
            "min_entropy": 3.2,
            "min_bytes_per_min": 200.0,
        }
    )
    now = datetime.now(UTC)

    # Benign DKIM / reverse DNS should never alert
    for i in range(6):
        assert (
            det.analyze(
                {
                    "event_id": f"dkim-{i}",
                    "timestamp": now + timedelta(seconds=i),
                    "client_ip": "10.0.0.1",
                    "qname_norm": f"s{i}._domainkey.example.com",
                    "qtype": "TXT",
                    "packet_size": 220,
                },
                state,
            )
            == []
        )
        assert (
            det.analyze(
                {
                    "event_id": f"ptr-{i}",
                    "timestamp": now + timedelta(seconds=i),
                    "client_ip": "10.0.0.1",
                    "qname_norm": f"{i}.0.168.192.in-addr.arpa",
                    "qtype": "PTR",
                    "packet_size": 120,
                },
                state,
            )
            == []
        )

    # Tunneling-like burst
    hits = []
    subs = [
        "a7f9c2e4b8d103948576abcdef1234",
        "99887766554433221100ffeeddccbb",
        "4a6f2c8e0b1d3f5a7c9e1b3d5f7a9c",
        "1f2e3d4c5b6a79880123456789abcd",
        "deadbeefcafebabe0123456789fedc",
    ]
    for i, sub in enumerate(subs):
        hits = det.analyze(
            {
                "event_id": f"tun-{i}",
                "timestamp": now + timedelta(seconds=i * 2),
                "client_ip": "10.0.0.99",
                "qname_norm": f"{sub}.exfil-sim.co.uk",
                "qtype": "TXT",
                "packet_size": 180,
            },
            state,
        )
    assert len(hits) == 1
    assert hits[0].features["registered_domain"] == "exfil-sim.co.uk"


def test_ml_dga_inference_and_safe_missing_fallback(tmp_path: Path) -> None:
    """ML DGA detector verifies SHA-256, explains features, and disables if missing/tampered."""
    state = BoundedDetectionState()
    det = MlDgaDetector({"model_path": "models/dga_model.json", "threshold": 0.65})
    assert det.status == "ready"

    benign = det.analyze(
        {"event_id": "g1", "client_ip": "10.0.0.1", "qname_norm": "google.com"}, state
    )
    assert benign == []

    dga = det.analyze(
        {"event_id": "d1", "client_ip": "10.0.0.1", "qname_norm": "x9k2m7q4p8z1v3n6.top"}, state
    )
    assert len(dga) == 1
    assert "top_contributors" in dga[0].features

    # Missing model -> gracefully disabled
    missing = MlDgaDetector({"model_path": str(tmp_path / "nope.json")})
    assert missing.status == "model_missing"
    assert missing.enabled is False

    # Tampered model -> hash_mismatch
    bad_model = tmp_path / "dga_model.json"
    bad_manifest = tmp_path / "dga_manifest.json"
    bad_model.write_text("{}", encoding="utf-8")
    bad_manifest.write_text(json.dumps({"model_sha256": "deadbeef"}), encoding="utf-8")
    tampered = MlDgaDetector({"model_path": str(bad_model)})
    assert tampered.status == "hash_mismatch"
    assert tampered.enabled is False


def test_fast_flux_spoofing_and_rebinding() -> None:
    """Fast-flux, spoofing/conflict, and DNS rebinding detectors emit clear evidence."""
    state = BoundedDetectionState()
    now = datetime.now(UTC)

    # Fast-flux
    ff = FastFluxDetector({"window_seconds": 300, "min_unique_ips": 4, "max_ttl": 300})
    ff_hits = []
    for i in range(4):
        ff_hits = ff.analyze(
            {
                "event_id": f"ff-{i}",
                "timestamp": now + timedelta(seconds=i),
                "client_ip": "10.0.0.2",
                "qname_norm": "flux.example.com",
                "ttl_min": 60,
                "answers": [{"rtype": "A", "value": f"198.51.100.{i + 1}", "ttl": 60}],
            },
            state,
        )
    assert len(ff_hits) == 1
    assert ff_hits[0].features["unique_ip_count"] == 4

    # Spoofing: unsolicited + conflicting TXID
    sp = DnsSpoofingDetector()
    unsol = sp.analyze(
        {
            "event_id": "sp-1",
            "status": "unsolicited_response",
            "client_ip": "10.0.0.3",
            "qname_norm": "bank.example.com",
            "txid": 42,
            "answers": [{"rtype": "A", "value": "203.0.113.5", "ttl": 60}],
        },
        state,
    )
    assert len(unsol) == 1
    sp.analyze(
        {
            "event_id": "sp-2",
            "status": "paired",
            "client_ip": "10.0.0.3",
            "qname_norm": "bank.example.com",
            "txid": 77,
            "answers": [{"rtype": "A", "value": "93.184.216.34", "ttl": 60}],
        },
        state,
    )
    conflict = sp.analyze(
        {
            "event_id": "sp-3",
            "status": "paired",
            "client_ip": "10.0.0.3",
            "qname_norm": "bank.example.com",
            "txid": 77,
            "answers": [{"rtype": "A", "value": "198.51.100.99", "ttl": 60}],
        },
        state,
    )
    assert len(conflict) == 1

    # Rebinding
    rb = DnsRebindingDetector()
    assert (
        rb.analyze(
            {
                "event_id": "rb-ok",
                "qname_norm": "printer.local",
                "answers": [{"rtype": "A", "value": "192.168.1.5", "ttl": 60}],
            },
            state,
        )
        == []
    )
    rb_hit = rb.analyze(
        {
            "event_id": "rb-bad",
            "client_ip": "10.0.0.4",
            "qname_norm": "evil-rebind.example.com",
            "answers": [{"rtype": "A", "value": "127.0.0.1", "ttl": 10}],
        },
        state,
    )
    assert len(rb_hit) == 1
    assert "127.0.0.1" in rb_hit[0].features["flagged_ips"]


def test_typosquat_and_homograph_detector() -> None:
    """Detects edit-distance typosquats, digit confusables, and punycode homographs."""
    state = BoundedDetectionState()
    assert levenshtein("paypal", "paypa1") == 1
    assert decode_idn("xn--pple-43d.com") == "аpple.com"

    det = TyposquatHomographDetector(
        {"max_edit_distance": 2}, protected_brands=["paypal.com", "apple.com"]
    )
    # Exact brand is safe
    assert det.analyze({"event_id": "ok", "qname_norm": "paypal.com"}, state) == []

    typo = det.analyze(
        {"event_id": "t1", "client_ip": "10.0.0.5", "qname_norm": "paypel.com"}, state
    )
    assert len(typo) == 1
    assert typo[0].features["technique"] == "typosquat"

    conf = det.analyze(
        {"event_id": "c1", "client_ip": "10.0.0.5", "qname_norm": "paypa1.com"}, state
    )
    assert len(conf) == 1

    homo = det.analyze(
        {"event_id": "h1", "client_ip": "10.0.0.5", "qname_raw": "xn--pple-43d.com"}, state
    )
    assert len(homo) == 1
    assert homo[0].features["technique"] == "homograph"


@pytest.mark.asyncio
async def test_protected_brands_api_crud() -> None:
    """Users can list, add, and delete protected brands via /api/v1/brands."""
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
        r_add = await client.post("/api/v1/brands", json={"domain": "acme.com", "label": "Acme"})
        assert r_add.status_code == 201
        bid = r_add.json()["id"]
        assert registry.protected_brands == ["acme.com"]

        r_list = await client.get("/api/v1/brands")
        assert r_list.status_code == 200
        assert len(r_list.json()) == 1

        r_del = await client.delete(f"/api/v1/brands/{bid}")
        assert r_del.status_code == 204

    await engine.dispose()
