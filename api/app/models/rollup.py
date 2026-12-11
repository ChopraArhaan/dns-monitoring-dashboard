"""Pre-aggregated DNS rollup models (1-minute and 1-hour buckets)."""

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, DateTime, Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class DnsRollup1m(Base):
    """1-minute DNS traffic rollup bucket."""

    __tablename__ = "dns_rollups_1m"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bucket_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    qtype: Mapped[str] = mapped_column(String(16), nullable=False, default="ALL")
    rcode: Mapped[str] = mapped_column(String(32), nullable=False, default="ALL")
    event_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    nxdomain_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    p50_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    p95_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    p99_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    top_domains: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    top_clients: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)


class DnsRollup1h(Base):
    """1-hour DNS traffic rollup bucket."""

    __tablename__ = "dns_rollups_1h"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bucket_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    qtype: Mapped[str] = mapped_column(String(16), nullable=False, default="ALL")
    rcode: Mapped[str] = mapped_column(String(32), nullable=False, default="ALL")
    event_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    nxdomain_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    p50_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    p95_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    p99_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    top_domains: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    top_clients: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
