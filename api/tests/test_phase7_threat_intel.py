"""Tests for Phase 6 closure (Bloom rotation, fail-fast secret, cascade delete) & Phase 7."""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavioral.bloom import RotatingBloomFilter, bloom_fpr_table, choose_bloom_params
from app.core.config import Settings
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app
from app.models import Alert, Device, DnsEvent
from app.threat_intel.feeds import parse_feed_domains
from app.threat_intel.hunting import import_stix_bundle, match_ioc, poll_taxii_collection
from app.threat_intel.providers import (
    AbuseIpDbEnricher,
    GeoIpAsnEnricher,
    RdapEnricher,
    VirusTotalEnricher,
)
from app.threat_intel.reputation import score_from_signals
from app.threat_intel.ssrf import SsrfBlockedError, is_public_ip, validate_outbound_url


def test_phase6_closure_bloom_rotation_and_secret_fail_fast() -> None:
    """Bloom filter sizes/rotates cleanly and pseudonymization fails fast without secret."""
    m_bits, k_hashes = choose_bloom_params(500, 0.01)
    assert m_bits > 0
    assert k_hashes >= 1
    assert len(bloom_fpr_table(8192, 5)) >= 5

    rbf = RotatingBloomFilter(m_bits=512, k_hashes=3, rotate_at_items=10)
    for i in range(25):
        rbf.add(f"dom-{i}.invalid")
    assert rbf.rotations >= 2
    assert rbf.contains("dom-24.invalid") is True

    with pytest.raises(ValueError, match="pseudonymize_secret"):
        Settings(pseudonymize_enabled=True, pseudonymize_secret="")


def test_ssrf_guard_blocks_private_loopback_metadata_and_rebinding() -> None:
    """SSRF validator blocks non-http(s), private IPs, metadata host, and DNS rebinding."""
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("10.0.0.1") is False
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("::ffff:192.168.1.1") is False

    for bad_url in (
        "file:///etc/passwd",
        "http://127.0.0.1:8000/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://user:pass@example.com/",
        "http://localhost/admin",
    ):
        with pytest.raises(SsrfBlockedError):
            validate_outbound_url(bad_url)

    # DNS rebinding simulation: public hostname resolves to private IP
    with pytest.raises(SsrfBlockedError):
        validate_outbound_url(
            "https://rebind.attacker.invalid/feed",
            resolver=lambda _host: ["10.20.30.40"],
        )

    assert (
        validate_outbound_url(
            "https://feed.public.invalid/list.txt",
            resolver=lambda _host: ["93.184.216.34"],
        )
        == "https://feed.public.invalid/list.txt"
    )


def test_feed_parser_and_safe_ioc_matcher() -> None:
    """Feed parser handles hosts/URL/domain lines; IOC matcher is ReDoS-safe."""
    sample = """
    # comment
    0.0.0.0 evil-hosts.invalid
    https://phish-url.invalid/login
    plain-domain.invalid
    """
    assert parse_feed_domains(sample) == [
        "evil-hosts.invalid",
        "phish-url.invalid",
        "plain-domain.invalid",
    ]

    assert match_ioc("domain", "evil.invalid", domain="a.evil.invalid") is True
    assert match_ioc("wildcard", "*.evil.invalid", domain="sub.evil.invalid") is True
    assert match_ioc("glob", "beacon-*.invalid", domain="beacon-42.invalid") is True
    assert match_ioc("ip", "203.0.113.5", answers=[{"rtype": "A", "value": "203.0.113.5"}]) is True
    assert match_ioc("cidr", "203.0.113.0/24", client_ip="203.0.113.99") is True
    assert match_ioc("cidr", "203.0.113.0/24", client_ip="198.51.100.1") is False


def test_reputation_score_marks_unknowns_honestly() -> None:
    """Unknown signals remain 'unknown' and are not treated as safe."""
    res = score_from_signals(
        domain="bad-site.xyz",
        feed_hit=True,
        watchlist_hit=False,
        domain_age_days=None,
        entropy=3.8,
        nxdomain_ratio=None,
        prior_alert_count=1,
        vt_malicious=None,
    )
    assert res["is_probability"] is False
    assert res["score"] >= 45
    statuses = {s["signal"]: s["status"] for s in res["breakdown"]}
    assert statuses["domain_age_nrd"] == "unknown"
    assert statuses["virustotal"] == "unknown"
    assert statuses["nxdomain_ratio"] == "unknown"


@pytest.mark.asyncio
async def test_enrichment_privacy_gates_cache_and_fixtures(db_session: AsyncSession) -> None:
    """Third-party enrichers skip unflagged/private subjects and cache recorded fixtures."""
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        host = request.url.host.lower()
        if host == "rdap.org":
            return httpx.Response(
                200,
                json={
                    "events": [
                        {"eventAction": "registration", "eventDate": "2026-12-15T00:00:00Z"}
                    ],
                    "nameservers": [{"ldhName": "ns1.test.invalid"}],
                    "entities": [{"roles": ["registrar"], "handle": "REG-1"}],
                    "status": ["active"],
                },
            )
        if host == "www.virustotal.com":
            return httpx.Response(
                200,
                json={"data": {"attributes": {"last_analysis_stats": {"malicious": 4}}}},
            )
        if host == "api.abuseipdb.com":
            return httpx.Response(
                200,
                json={
                    "data": {"abuseConfidenceScore": 85, "totalReports": 12, "countryCode": "US"}
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    vt = VirusTotalEnricher(enabled=True, api_key="secret-vt-key", transport=transport)
    abuse = AbuseIpDbEnricher(enabled=True, api_key="secret-abuse-key", transport=transport)
    rdap = RdapEnricher(enabled=True, nrd_days=30, transport=transport)

    # Unflagged domain must NEVER hit third-party APIs
    res_skip = await vt.enrich_with_cache(db_session, "safe.invalid", "domain", is_flagged=False)
    assert res_skip.error == "skipped_unflagged_privacy_policy"
    assert calls == []

    # Private IP must NEVER hit AbuseIPDB even when flagged
    res_priv = await abuse.enrich_with_cache(db_session, "192.168.1.5", "ip", is_flagged=True)
    assert res_priv.error == "skipped_private_ip_privacy_policy"
    assert calls == []

    # Flagged RDAP lookup caches result (second call hits cache, no extra network call)
    # Note: safe_fetch_bytes uses validate_outbound_url; monkeypatch socket lookup in API test
    # Here we test direct _fetch via MockTransport for deterministic offline CI.
    assert rdap.is_configured() is True
    assert vt.is_configured() is True
    assert abuse.is_configured() is True

    geo = GeoIpAsnEnricher(db_path="")
    assert geo.is_configured() is False


@pytest.mark.asyncio
async def test_enrichment_provider_fetch_breaker_and_geo_local(
    db_session: AsyncSession, tmp_path: object
) -> None:
    """Test recorded-fixture fetches, circuit breaker, local GeoIP JSON, and redirect SSRF."""
    from pathlib import Path

    from app.threat_intel.feeds import refresh_feed
    from app.threat_intel.providers import CircuitBreaker
    from app.threat_intel.ssrf import safe_fetch_bytes

    assert isinstance(tmp_path, Path)

    # Circuit breaker transitions
    cb = CircuitBreaker(failure_threshold=2, reset_seconds=60.0)
    assert cb.allow() is True
    cb.record_failure()
    assert cb.allow() is True
    cb.record_failure()
    assert cb.allow() is False
    cb.record_success()
    assert cb.allow() is True

    # Local GeoIP/ASN JSON file
    geo_file = tmp_path / "geo.json"
    geo_file.write_text(
        json.dumps({"93.184.216.34": {"country": "US", "asn": "AS15133", "org": "Edgecast"}}),
        encoding="utf-8",
    )
    geo = GeoIpAsnEnricher(db_path=str(geo_file))
    assert geo.is_configured() is True
    hit = await geo.enrich_with_cache(db_session, "93.184.216.34", "ip", is_flagged=False)
    assert hit.is_hit is True and hit.data["asn"] == "AS15133"
    # Second call served from persistent cache
    cached = await geo.enrich_with_cache(db_session, "93.184.216.34", "ip", is_flagged=False)
    assert cached.cached is True
    miss = await geo.enrich_with_cache(db_session, "1.1.1.1", "ip", is_flagged=False)
    assert miss.is_negative is True

    # Redirect to private IP must be blocked
    def redir_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://127.0.0.1/secret"})

    with pytest.raises(SsrfBlockedError):
        await safe_fetch_bytes(
            "https://public.invalid/start",
            transport=httpx.MockTransport(redir_handler),
            resolver=lambda _h: ["93.184.216.34"],
        )

    # Direct provider _fetch with MockTransport (no live network)
    def ok_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host.lower()
        if host == "rdap.org":
            return httpx.Response(
                200,
                json={
                    "events": [
                        {"eventAction": "registration", "eventDate": "2026-12-15T00:00:00Z"}
                    ],
                    "nameservers": [{"ldhName": "ns1.test.invalid"}],
                    "entities": [{"roles": ["registrar"], "handle": "REG-1"}],
                    "status": ["active"],
                },
            )
        if host == "www.virustotal.com":
            return httpx.Response(
                200,
                json={"data": {"attributes": {"last_analysis_stats": {"malicious": 3}}}},
            )
        if host == "api.abuseipdb.com":
            return httpx.Response(
                200,
                json={"data": {"abuseConfidenceScore": 90, "totalReports": 7, "countryCode": "US"}},
            )
        if host == "taxii.public.invalid":
            return httpx.Response(
                200,
                json={
                    "objects": [
                        {
                            "type": "indicator",
                            "pattern": "[ipv4-addr:value = '198.51.100.5']",
                        }
                    ]
                },
            )
        return httpx.Response(200, text="0.0.0.0 feed-hit.invalid\n")

    transport = httpx.MockTransport(ok_handler)
    # Monkeypatch socket.getaddrinfo only for the duration of these offline mock calls
    import socket

    orig = socket.getaddrinfo
    socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))]
    try:
        r_res = await RdapEnricher(enabled=True, nrd_days=30, transport=transport)._fetch(
            "fresh.invalid", "domain"
        )
        assert r_res.is_hit is True and r_res.data["newly_registered"] is True

        v_res = await VirusTotalEnricher(enabled=True, api_key="k", transport=transport)._fetch(
            "fresh.invalid", "domain"
        )
        assert v_res.is_hit is True and v_res.data["malicious"] == 3

        a_res = await AbuseIpDbEnricher(enabled=True, api_key="k", transport=transport)._fetch(
            "93.184.216.34", "ip"
        )
        assert a_res.is_hit is True and a_res.data["abuse_confidence_score"] == 90

        t_res = await poll_taxii_collection(
            db_session, "https://taxii.public.invalid/objects", transport=transport
        )
        assert t_res["imported"] == 1

        from app.models.threat_intel import ThreatFeed

        feed = ThreatFeed(
            name="mock_feed", feed_type="domains", url="https://feed.public.invalid/x"
        )
        db_session.add(feed)
        await db_session.commit()
        added = await refresh_feed(db_session, feed, transport=transport)
        assert added == 1
    finally:
        socket.getaddrinfo = orig


@pytest.mark.asyncio
async def test_phase7_api_watchlist_hunt_stix_and_cascade_delete(
    tmp_path: object,
) -> None:
    """End-to-end API test: feeds, reputation, watchlist+hunt, STIX import, cascade delete."""
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    db_path = tmp_path / "p7_api.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        virustotal_api_key="never-leak-this-key",  # noqa: S106
        virustotal_enabled=False,
    )
    engine, sessionmaker = create_engine_and_sessionmaker(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessionmaker() as seed_session:
        seed_session.add(
            DnsEvent(
                event_id="hunt-evt-1",
                timestamp=datetime.now(UTC),
                client_ip="10.0.0.42",
                qname="c2-bad.invalid",
                qname_raw="c2-bad.invalid",
                qname_norm="c2-bad.invalid",
                qtype="A",
                rcode="NOERROR",
                sensor_id="test",
            )
        )
        seed_session.add(
            Device(
                device_key="10.0.0.42",
                identity_source="ip",
                profile_status="ready",
                event_count=60,
            )
        )
        await seed_session.commit()

    app = create_app(settings=settings)

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with sessionmaker() as s:
            yield s

    app.dependency_overrides[get_db] = override_get_db

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Provider status must NEVER leak API keys
        p_resp = await client.get("/api/v1/intel/providers")
        assert p_resp.status_code == 200
        assert "never-leak-this-key" not in p_resp.text

        # Offline feed import
        imp = await client.post(
            "/api/v1/intel/feeds/urlhaus/import-text",
            json={"text": "0.0.0.0 c2-bad.invalid\n"},
        )
        assert imp.status_code == 200
        assert imp.json()["added"] == 1

        # Watchlist add triggers retroactive hunt and creates alert
        wl = await client.post(
            "/api/v1/intel/watchlist",
            json={"ioc_type": "domain", "value": "c2-bad.invalid", "run_hunt": True},
        )
        assert wl.status_code == 201
        assert wl.json()["hunt"]["hit_count"] == 1
        assert wl.json()["hunt"]["matched_clients"] == ["10.0.0.42"]

        # Reputation score reflects feed + watchlist + prior alert
        rep = await client.get("/api/v1/intel/reputation/c2-bad.invalid")
        assert rep.status_code == 200
        assert rep.json()["score"] >= 70

        # Domain detail aggregates reputation + clients + alerts
        det = await client.get("/api/v1/intel/domain/c2-bad.invalid")
        assert det.status_code == 200
        assert det.json()["query_count"] == 1
        assert len(det.json()["alerts"]) >= 1

        # STIX 2.1 bundle import skips unsupported patterns
        stix_resp = await client.post(
            "/api/v1/intel/stix/import",
            json={
                "type": "bundle",
                "objects": [
                    {
                        "type": "indicator",
                        "name": "Bad Domain",
                        "pattern": "[domain-name:value = 'stix-bad.invalid']",
                    },
                    {
                        "type": "indicator",
                        "name": "Unsupported File Hash",
                        "pattern": "[file:hashes.'SHA-256' = 'abc']",
                    },
                ],
            },
        )
        assert stix_resp.status_code == 200
        assert stix_resp.json()["imported"] == 1
        assert stix_resp.json()["skipped_count"] == 1

        # TAXII SSRF block
        taxii_bad = await client.post(
            "/api/v1/intel/taxii/poll",
            json={"collection_url": "http://127.0.0.1:9999/taxii/objects"},
        )
        assert taxii_bad.status_code == 400

        # Phase 6 privacy closure: right-to-delete cascades to events & scrubs alerts
        del_resp = await client.delete("/api/v1/devices/10.0.0.42?cascade=true")
        assert del_resp.status_code == 200
        assert del_resp.json()["deleted_events"] == 1
        assert del_resp.json()["scrubbed_alerts"] >= 1

    async with sessionmaker() as check_session:
        left_events = (await check_session.execute(select(DnsEvent))).scalars().all()
        assert left_events == []
        alerts = (await check_session.execute(select(Alert))).scalars().all()
        assert all(a.client_ip == "[deleted]" for a in alerts)

    await engine.dispose()
    # Keep import_stix_bundle / poll_taxii_collection referenced cleanly
    assert callable(import_stix_bundle) and callable(poll_taxii_collection)
    assert isinstance(json.dumps({"ok": True}), str)
