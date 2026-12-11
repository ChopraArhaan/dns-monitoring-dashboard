"""Pydantic schemas for the ingestion endpoint and pipeline status."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class DnsEventIngestItem(BaseModel):
    """Validated DNS event payload accepted by `/api/v1/ingest/events`."""

    event_id: str = Field(min_length=8, max_length=64)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    client_ip: str = Field(min_length=1, max_length=128)
    client_port: int | None = None
    server_ip: str | None = Field(default=None, max_length=128)
    server_port: int | None = None
    qname: str = Field(max_length=255)
    qname_raw: str = Field(default="", max_length=255)
    qname_norm: str = Field(default="", max_length=255)
    qtype: str = Field(default="A", max_length=16)
    rcode: str = Field(default="NOERROR", max_length=32)
    txid: int | None = None
    protocol: Literal["UDP", "TCP"] = "UDP"
    latency_ms: float | None = None
    answers: list[dict[str, Any]] = Field(default_factory=list)
    flags: dict[str, bool] = Field(default_factory=dict)
    edns0: dict[str, Any] | None = None
    packet_size: int = 0
    ttl_min: int | None = None
    status: Literal["paired", "unanswered", "unsolicited_response"] = "paired"
    sensor_id: str = Field(default="local", max_length=64)


class IngestResponse(BaseModel):
    """Response returned by `/api/v1/ingest/events`."""

    accepted: int
    dropped: int
    queue_depth: int


class PipelineStatusResponse(BaseModel):
    """JSON status for `/api/pipeline/status`."""

    queue_depth: int
    queue_maxsize: int
    received: int
    parsed: int
    dropped: int
    inserted: int
    deduplicated: int
    errors: int
    lag_seconds: float
