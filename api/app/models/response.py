"""ORM models for Phase 9 response: notification channels, deliveries, blocks, honeytokens."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class NotificationChannel(Base):
    """Configured notification destination with encrypted write-only secret and quiet hours."""

    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    channel_type: Mapped[str] = mapped_column(
        String(24), nullable=False
    )  # email|slack|discord|telegram|webhook
    secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False, default="")
    secret_last4: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    config: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    quiet_start_hour: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quiet_end_hour: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quiet_timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    critical_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    rate_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class NotificationDelivery(Base):
    """Idempotent delivery log & dead-letter queue for outbound notifications."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (Index("ix_notif_deliv_status", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    dedupe_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    severity: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class BlockAction(Base):
    """Approval-gated blocklist entry with collateral estimate, owner, expiry & rollback."""

    __tablename__ = "block_actions"
    __table_args__ = (Index("ix_block_actions_domain_status", "domain", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="proposed", index=True
    )  # proposed|approved|active|rejected|expired|rolled_back
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_ref: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    owner: Mapped[str] = mapped_column(String(120), nullable=False, default="analyst")
    proposed_by: Mapped[str] = mapped_column(String(120), nullable=False, default="system")
    approved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    collateral_clients: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    collateral_queries: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class Honeytoken(Base):
    """Internal canary hostname that raises high-confidence alerts when queried."""

    __tablename__ = "honeytokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    zone: Mapped[str] = mapped_column(String(128), nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    planted_location: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    owner: Mapped[str] = mapped_column(String(120), nullable=False, default="security")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active", index=True)
    ignore_ips: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
