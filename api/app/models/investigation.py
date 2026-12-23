"""ORM models for Phase 8 investigation: passive DNS, incidents, and analyst notes."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class PassiveDnsRecord(Base):
    """Aggregated passive-DNS history: (rrname, rrtype, rdata) with first/last seen and count."""

    __tablename__ = "passive_dns"
    __table_args__ = (
        UniqueConstraint("rrname", "rrtype", "rdata", name="uq_passive_dns_triple"),
        Index("ix_passive_dns_rdata", "rdata"),
        Index("ix_passive_dns_last_seen", "last_seen"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rrname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    rrtype: Mapped[str] = mapped_column(String(16), nullable=False)
    rdata: Mapped[str] = mapped_column(String(255), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    sensor_id: Mapped[str] = mapped_column(String(64), nullable=False, default="local")


class Incident(Base):
    """Correlated multi-stage attack-chain incident grouping related findings."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_primary_client", "primary_client"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    severity: Mapped[int] = mapped_column(Integer, nullable=False, default=40)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.7)
    primary_client: Mapped[str | None] = mapped_column(String(128), nullable=True)
    entities: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    finding_ids: Mapped[list[int]] = mapped_column(JSON, nullable=False, default=list)
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    reasons: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    timeline: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class AnalystNote(Base):
    """XSS-sanitized analyst note attached to an alert or incident."""

    __tablename__ = "analyst_notes"
    __table_args__ = (Index("ix_analyst_notes_target", "target_type", "target_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)  # alert | incident
    target_id: Mapped[int] = mapped_column(Integer, nullable=False)
    author: Mapped[str] = mapped_column(String(120), nullable=False, default="analyst")
    body_raw: Mapped[str] = mapped_column(Text, nullable=False)
    body_sanitized: Mapped[str] = mapped_column(Text, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
