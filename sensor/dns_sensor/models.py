"""Typed data models for parsed DNS packets and ingested events."""

from datetime import UTC, datetime
from hashlib import sha256
from typing import Any, Literal

from pydantic import BaseModel, Field


class DnsAnswer(BaseModel):
    """Single resource record from a DNS answer section."""

    rtype: str
    value: str
    ttl: int


class ParsedDnsMessage(BaseModel):
    """Normalized representation of a single DNS query or response packet."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    protocol: Literal["UDP", "TCP"] = "UDP"
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    txid: int
    is_response: bool
    qname_raw: str
    qname_norm: str
    qtype: str
    rcode: str
    flags: dict[str, bool] = Field(default_factory=dict)
    edns0: dict[str, Any] | None = None
    answers: list[DnsAnswer] = Field(default_factory=list)
    ttl_min: int | None = None
    packet_size: int = 0


class DnsEventPayload(BaseModel):
    """Event emitted by the sensor after query/response pairing."""

    event_id: str
    timestamp: datetime
    client_ip: str
    client_port: int | None = None
    server_ip: str | None = None
    server_port: int | None = None
    qname: str
    qname_raw: str
    qname_norm: str
    qtype: str
    rcode: str
    txid: int | None = None
    protocol: Literal["UDP", "TCP"] = "UDP"
    latency_ms: float | None = None
    answers: list[dict[str, Any]] = Field(default_factory=list)
    flags: dict[str, bool] = Field(default_factory=dict)
    edns0: dict[str, Any] | None = None
    packet_size: int = 0
    ttl_min: int | None = None
    status: Literal["paired", "unanswered", "unsolicited_response"] = "paired"
    sensor_id: str = "local"

    @staticmethod
    def build_event_id(
        timestamp: datetime,
        client_ip: str,
        qname_norm: str,
        qtype: str,
        txid: int | None,
        status: str,
        seq: int = 0,
    ) -> str:
        """Compute a deterministic idempotency key for an event."""
        raw = f"{timestamp.isoformat()}|{client_ip}|{qname_norm}|{qtype}|{txid}|{status}|{seq}"
        return sha256(raw.encode("utf-8")).hexdigest()
