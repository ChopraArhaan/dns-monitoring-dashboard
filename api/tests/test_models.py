"""Tests for SQLAlchemy ORM models and Alembic migrations."""

from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from alembic import command
from app.models import Alert, Client, DnsEvent
from app.schemas.health import AlertRead, DnsEventRead


@pytest.mark.asyncio
async def test_create_and_query_models(db_session: AsyncSession) -> None:
    """ORM models persist and serialize cleanly via Pydantic schemas."""
    client = Client(ip_address="192.168.1.42", hostname="workstation-01", query_count=1)
    event = DnsEvent(
        event_id="test-evt-001",
        client_ip="192.168.1.42",
        qname="example.com",
        qname_raw="example.com",
        qname_norm="example.com",
        qtype="A",
        rcode="NOERROR",
        txid=4242,
        protocol="UDP",
        latency_ms=12.4,
        answers=["93.184.216.34"],
        sensor_id="sim-01",
    )
    alert = Alert(
        detector="entropy_v1",
        severity=75,
        status="new",
        title="High-entropy domain query",
        client_ip="192.168.1.42",
        domain="xk3j9a8s7d6f.example.com",
        reasons=["Shannon entropy 4.12 exceeds threshold 3.8"],
        features={"entropy": 4.12, "label_length": 12},
    )

    db_session.add_all([client, event, alert])
    await db_session.commit()

    fetched_event = (await db_session.execute(select(DnsEvent))).scalar_one()
    fetched_alert = (await db_session.execute(select(Alert))).scalar_one()

    event_schema = DnsEventRead.model_validate(fetched_event)
    alert_schema = AlertRead.model_validate(fetched_alert)

    assert event_schema.qname == "example.com"
    assert event_schema.answers == ["93.184.216.34"]
    assert alert_schema.severity == 75
    assert alert_schema.features["entropy"] == 4.12


def test_alembic_upgrade_head(tmp_path: Path) -> None:
    """Alembic initial migration applies cleanly to a fresh database."""
    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "alembic_test.db"

    cfg = Config(str(api_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(api_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    command.upgrade(cfg, "head")

    import sqlite3

    with sqlite3.connect(db_file) as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    assert {
        "clients",
        "dns_events",
        "alerts",
        "dns_rollups_1m",
        "dns_rollups_1h",
        "saved_views",
        "allowlist_entries",
        "blocklist_entries",
        "protected_brands",
        "devices",
        "enrichment_cache",
        "threat_feeds",
        "watchlist_iocs",
        "hunt_jobs",
        "reputation_records",
        "passive_dns",
        "incidents",
        "analyst_notes",
        "notification_channels",
        "notification_deliveries",
        "block_actions",
        "honeytokens",
        "alembic_version",
    }.issubset(tables)
    assert Client.__tablename__ == "clients"
