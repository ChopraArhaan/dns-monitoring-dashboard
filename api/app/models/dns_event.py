"""DNS query/response event model."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class DnsEvent(Base):
    """Represents a captured or simulated DNS query/response pair."""

    __tablename__ = "dns_events"
    __table_args__ = (
        Index("ix_dns_events_client_ts", "client_ip", "timestamp"),
        Index("ix_dns_events_qname_ts", "qname_norm", "timestamp"),
        Index("ix_dns_events_rcode_ts", "rcode", "timestamp"),
        Index("ix_dns_events_qtype_ts", "qtype", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
        index=True,
    )
    client_ip: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    client_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    server_ip: Mapped[str | None] = mapped_column(String(128), nullable=True)
    server_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    qname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    qname_raw: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    qname_norm: Mapped[str] = mapped_column(String(255), nullable=False, default="", index=True)
    qtype: Mapped[str] = mapped_column(String(16), nullable=False, default="A")
    rcode: Mapped[str] = mapped_column(String(32), nullable=False, default="NOERROR")
    txid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(8), nullable=False, default="UDP")
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    answers: Mapped[list[Any] | None] = mapped_column(JSON, nullable=True)
    flags: Mapped[dict[str, bool] | None] = mapped_column(JSON, nullable=True)
    edns0: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    packet_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ttl_min: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="paired")
    sensor_id: Mapped[str] = mapped_column(String(64), nullable=False, default="local")
