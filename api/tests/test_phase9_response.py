"""Tests for Phase 9 response: admin gate, secrets, quiet hours, blocklists, canaries, SIEM."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import encrypt_secret, mask_last4
from app.db.base import Base
from app.db.session import create_engine_and_sessionmaker, get_db
from app.main import create_app
from app.models import Incident
from app.response.blocklists import export_blocklist, is_never_block, validate_block_hostname
from app.response.honeytokens import generate_canary_hostname
from app.response.notifications import (
    defang_indicator,
    format_channel_message,
    is_in_quiet_hours,
    sign_webhook_payload,
)
from app.response.siem_reports import (
    escape_cef_value,
    format_opensearch_bulk,
    format_syslog_cef,
    render_incident_markdown,
    render_minimal_pdf,
)


def test_admin_token_required_in_prod_and_secret_masking() -> None:
    """Production refuses startup without ADMIN_TOKEN; secrets mask to last 4 only."""
    with pytest.raises(ValueError, match="admin_token"):
        Settings(api_env="production", admin_token="")
    enc = encrypt_secret("super-secret-webhook-token-9876", "env-key")
    assert "super-secret" not in enc
    assert mask_last4("super-secret-webhook-token-9876") == "****9876"


def test_defang_quiet_hours_and_webhook_signing() -> None:
    """Messages are defanged, quiet hours respect overnight windows + critical override."""
    assert "hxxps://" in defang_indicator("https://evil.example.com")
    assert "evil[.]example[.]com" in defang_indicator("evil.example.com")
    formatted = format_channel_message("slack", "<b>alert</b>", "evil.com\u202e")
    assert "&lt;b&gt;" in formatted and "\u202e" not in formatted

    night_utc = datetime(2026, 12, 24, 23, 30, tzinfo=UTC)
    assert is_in_quiet_hours(
        now_utc=night_utc, start_hour=22, end_hour=7, tz_name="UTC", severity=40
    )
    assert not is_in_quiet_hours(
        now_utc=night_utc,
        start_hour=22,
        end_hour=7,
        tz_name="UTC",
        severity=95,
        critical_override=True,
    )
    # Valid DST transition checks (America/New_York spring forward & fall back)
    spring_utc = datetime(2026, 3, 8, 6, 30, tzinfo=UTC)  # 01:30 EST (before 02:00 jump)
    assert is_in_quiet_hours(
        now_utc=spring_utc, start_hour=22, end_hour=7, tz_name="America/New_York", severity=40
    )
    spring_after_utc = datetime(2026, 3, 8, 11, 30, tzinfo=UTC)  # 07:30 EDT (after jump)
    assert not is_in_quiet_hours(
        now_utc=spring_after_utc, start_hour=22, end_hour=7, tz_name="America/New_York", severity=40
    )
    fall_utc = datetime(2026, 11, 1, 11, 30, tzinfo=UTC)  # 06:30 EST (still in quiet hours)
    assert is_in_quiet_hours(
        now_utc=fall_utc, start_hour=22, end_hour=7, tz_name="America/New_York", severity=40
    )

    body, sig = sign_webhook_payload({"event": "alert"}, "whsec", 1700000000)
    assert body == '{"event":"alert"}' and sig.startswith("t=1700000000,v1=")


def test_blocklist_validation_never_block_and_all_exports() -> None:
    """Injection characters are rejected; NEVER-BLOCK blocks hubs; all 6 formats export."""
    for bad in ("evil.com; rm -rf /", "a.com\nb.com", "foo$bar.com", "bad #comment", "not a host"):
        with pytest.raises(ValueError):
            validate_block_hostname(bad)

    assert is_never_block("google.com")[0] is True
    assert is_never_block("host.corp")[0] is True
    assert is_never_block("evil-c2.invalid")[0] is False

    for fmt in ("hosts", "plain", "rpz", "pihole", "unbound", "bind"):
        out, media, etag = export_blocklist(["evil-c2.invalid", "bad;inject"], fmt)
        assert media == "text/plain" and etag.startswith('"')
        assert "inject" not in out


def test_canary_siem_cef_opensearch_and_reports() -> None:
    """Canary generation, CEF escaping, OpenSearch bulk, Markdown & PDF reports work safely."""
    host = generate_canary_hostname("VPN Backup!", "corp.internal")
    assert host.startswith("vpn-backup-") and host.endswith(".corp.internal")

    assert "\\=" in escape_cef_value("k=v\\x\n")
    cef = format_syslog_cef({"detector": "ml_dga", "severity": 85, "title": "DGA|hit"})
    assert cef.startswith("<134>1 ") and "CEF:0|" in cef and "|8|" in cef

    bulk = format_opensearch_bulk([{"id": 1, "title": "alert"}])
    assert '"_index": "dns-alerts"' in bulk

    md, digest = render_incident_markdown(
        {
            "id": 7,
            "title": "Test Incident",
            "status": "open",
            "severity": 82,
            "confidence": 0.9,
            "primary_client": "10.0.0.10",
            "entities": ["10.0.0.10", "bad.invalid"],
            "finding_ids": [1, 2],
            "mitre_techniques": ["T1071.004"],
            "reasons": ["corroborated"],
            "timeline": [],
        },
        redacted=True,
    )
    assert "10.0.0.10" not in md and "[redacted]" in md and len(digest) == 64
    pdf = render_minimal_pdf(md)
    assert pdf.startswith(b"%PDF-1.4") and b"%%EOF" in pdf


@pytest.mark.asyncio
async def test_phase9_api_admin_gate_blocks_honeytokens_and_reports(tmp_path: Path) -> None:
    """End-to-end API test for admin gate, masked secrets, blocks, honeytokens & reports."""
    db_path = tmp_path / "p9.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        admin_token="test-admin-secret",  # noqa: S106
        notification_encryption_key="test-enc-key",  # noqa: S106
    )
    engine, sessionmaker = create_engine_and_sessionmaker(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with sessionmaker() as s:
        s.add(
            Incident(
                title="Chain 1",
                status="open",
                severity=82,
                primary_client="10.0.0.99",
                entities=["10.0.0.99"],
                finding_ids=[1],
                mitre_techniques=["T1071.004"],
                reasons=["test"],
                timeline=[],
            )
        )
        await s.commit()

    app = create_app(settings=settings)

    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with sessionmaker() as sess:
            yield sess

    app.dependency_overrides[get_db] = override_db
    auth = {"Authorization": "Bearer test-admin-secret"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Unauthenticated mutation must be rejected with 401
        r_unauth = await client.post(
            "/api/v1/response/channels",
            json={"name": "ops", "channel_type": "webhook", "secret": "whsec-12345"},
        )
        assert r_unauth.status_code == 401

        # SSRF guard blocks loopback/metadata webhook URLs
        r_ssrf = await client.post(
            "/api/v1/response/channels",
            headers=auth,
            json={
                "name": "bad-wh",
                "channel_type": "webhook",
                "secret": "https://169.254.169.254/latest/meta-data",
            },
        )
        assert r_ssrf.status_code == 400

        # Authenticated channel creation never returns plaintext secret
        r_ch = await client.post(
            "/api/v1/response/channels",
            headers=auth,
            json={"name": "ops", "channel_type": "webhook", "secret": "whsec-12345"},
        )
        assert r_ch.status_code == 201
        assert "whsec-12345" not in r_ch.text
        assert r_ch.json()["secret_last4"] == "****2345"  # noqa: S105
        ch_id = r_ch.json()["id"]

        r_test = await client.post(f"/api/v1/response/channels/{ch_id}/test", headers=auth)
        assert r_test.status_code == 200 and r_test.json()["status"] == "delivered"

        # NEVER-BLOCK refuses google.com
        r_nb = await client.post(
            "/api/v1/response/blocks/propose",
            headers=auth,
            json={"domain": "google.com"},
        )
        assert r_nb.status_code == 409

        # Valid proposal -> approve -> appears in RPZ export -> ETag 304
        r_prop = await client.post(
            "/api/v1/response/blocks/propose",
            headers=auth,
            json={"domain": "c2-drop.invalid"},
        )
        assert r_prop.status_code == 201
        bid = r_prop.json()["id"]

        r_app = await client.post(
            f"/api/v1/response/blocks/{bid}/decision",
            headers=auth,
            json={"decision": "approve", "actor": "admin"},
        )
        assert r_app.status_code == 200 and r_app.json()["status"] == "active"

        r_exp = await client.get("/api/v1/response/blocks/export/rpz")
        assert r_exp.status_code == 200 and "c2-drop.invalid IN CNAME ." in r_exp.text
        etag = r_exp.headers["etag"]
        r_304 = await client.get(
            "/api/v1/response/blocks/export/rpz", headers={"If-None-Match": etag}
        )
        assert r_304.status_code == 304

        # Honeytoken create + hit raises alert + scanner IP ignored
        r_ht = await client.post(
            "/api/v1/response/honeytokens",
            headers=auth,
            json={"label": "db-admin", "zone": "corp.internal", "ignore_ips": ["10.9.9.9"]},
        )
        assert r_ht.status_code == 201
        ht_host = r_ht.json()["hostname"]

        r_ign = await client.post(
            "/api/v1/response/honeytokens/check",
            headers=auth,
            json={"qname": ht_host, "client_ip": "10.9.9.9"},
        )
        assert r_ign.json()["hit"] is False

        r_hit = await client.post(
            "/api/v1/response/honeytokens/check",
            headers=auth,
            json={"qname": ht_host, "client_ip": "10.0.0.77"},
        )
        assert r_hit.json()["hit"] is True and r_hit.json()["alert_id"] is not None

        # SIEM + Reports
        assert (await client.get("/api/v1/response/siem/cef")).status_code == 200
        assert (await client.get("/api/v1/response/siem/opensearch")).status_code == 200
        r_md = await client.get("/api/v1/response/reports/1?format=md&redacted=true")
        assert r_md.status_code == 200 and "10.0.0.99" not in r_md.text
        r_pdf = await client.get("/api/v1/response/reports/1?format=pdf")
        assert r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF-1.4")

    await engine.dispose()
