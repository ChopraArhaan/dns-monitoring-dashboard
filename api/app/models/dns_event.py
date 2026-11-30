"""DNS query/response event model."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class DnsEvent(Base):
    """Represents a captured or simulated DNS query/response pair."""

    __tablename__ = "dns_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
        index=True,
    )
    client_ip: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    qname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    qtype: Mapped[str] = mapped_column(String(16), nullable=False, default="A")
    rcode: Mapped[str] = mapped_column(String(32), nullable=False, default="NOERROR")
    txid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False, default="UDP")
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    answers: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    sensor_id: Mapped[str] = mapped_column(String(64), nullable=False, default="local")
