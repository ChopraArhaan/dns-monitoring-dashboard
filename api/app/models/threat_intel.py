"""ORM models for threat intelligence, enrichment cache, feeds, watchlist, and hunting."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class EnrichmentCache(Base):
    """Persistent positive/negative cache for pluggable enrichment providers."""

    __tablename__ = "enrichment_cache"
    __table_args__ = (
        UniqueConstraint("provider", "subject_type", "subject", name="uq_enrich_prov_subj"),
        Index("ix_enrichment_cache_expires", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    subject_type: Mapped[str] = mapped_column(String(16), nullable=False)  # domain | ip
    subject: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    is_hit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_negative: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ThreatFeed(Base):
    """Configured threat-intelligence abuse feed and refresh health."""

    __tablename__ = "threat_feeds"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    feed_type: Mapped[str] = mapped_column(String(32), nullable=False, default="domains")
    url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    license_note: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    attribution: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_refresh_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class WatchlistIoc(Base):
    """Analyst-managed IOC watchlist entry (domains, wildcards, IPs/CIDRs, safe globs)."""

    __tablename__ = "watchlist_iocs"
    __table_args__ = (Index("ix_watchlist_type_value", "ioc_type", "value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="manual")
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class HuntJob(Base):
    """Retroactive historical hunt job against stored DNS events."""

    __tablename__ = "hunt_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    ioc_type: Mapped[str] = mapped_column(String(24), nullable=False)
    ioc_value: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", index=True)
    lookback_days: Mapped[int] = mapped_column(Integer, nullable=False, default=7)
    scanned_events: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    matched_clients: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence_event_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ReputationRecord(Base):
    """Cached unified explainable domain reputation score."""

    __tablename__ = "reputation_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    freshness: Mapped[str] = mapped_column(String(24), nullable=False, default="unknown")
    breakdown: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    computed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
