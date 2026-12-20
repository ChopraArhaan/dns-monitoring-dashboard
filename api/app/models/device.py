"""Per-device behavioral profile model."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Device(Base):
    """Stores behavioral baseline and compact seen-domain sketch for a monitored device."""

    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    identity_source: Mapped[str] = mapped_column(String(32), nullable=False, default="ip")
    display_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    peer_group: Mapped[str] = mapped_column(
        String(64), nullable=False, default="default", index=True
    )
    is_pseudonymized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_forwarder: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    profile_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="learning", index=True
    )
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    nxdomain_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False, index=True
    )
    learning_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    active_hours: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False, default=dict)
    qtype_counts: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False, default=dict)
    tld_counts: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False, default=dict)
    domain_counts: Mapped[dict[str, int]] = mapped_column(JSON, nullable=False, default=dict)
    seen_domain_bloom: Mapped[str] = mapped_column(Text, nullable=False, default="")
    baseline_hourly_volume: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    expected_behaviors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    reset_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
