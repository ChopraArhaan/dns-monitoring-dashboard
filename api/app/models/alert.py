"""Explainable security alert model."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Alert(Base):
    """Represents a threat-detection finding with explainable evidence and dedup state."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
        index=True,
    )
    detector: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detector_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    severity: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.8)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new", index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    reasons: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    features: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    evidence_event_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    dedup_key: Mapped[str] = mapped_column(String(255), nullable=False, default="", index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
        index=True,
    )
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    mitre_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    updated_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
