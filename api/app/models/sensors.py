"""ORM models for Phase 11 remote multi-sensor registry and replay-protection nonces."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class SensorRegistration(Base):
    """Registered remote sensor with ingest-only hashed API key and health metadata."""

    __tablename__ = "sensor_registrations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sensor_id: Mapped[str] = mapped_column(String(80), nullable=False, unique=True, index=True)
    site_label: Mapped[str] = mapped_column(
        String(64), nullable=False, default="default", index=True
    )
    api_key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    key_last4: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    last_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    spool_depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    drop_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    clock_skew_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class SensorReplayNonce(Base):
    """Replay-protection nonces scoped per sensor."""

    __tablename__ = "sensor_replay_nonces"
    __table_args__ = (UniqueConstraint("sensor_id", "nonce", name="uq_sensor_nonce"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sensor_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
