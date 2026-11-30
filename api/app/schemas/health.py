"""Pydantic schemas for health, version, and core resources."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    """Response schema for `/health`."""

    status: Literal["ok", "degraded"]
    database: Literal["connected", "error"]
    service: str
    version: str


class VersionResponse(BaseModel):
    """Response schema for `/version`."""

    name: str
    version: str
    environment: str


class DnsEventRead(BaseModel):
    """Read schema for a DNS event."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    client_ip: str
    qname: str
    qtype: str
    rcode: str
    protocol: str
    latency_ms: float | None = None
    answers: list[Any] | None = None
    sensor_id: str


class AlertRead(BaseModel):
    """Read schema for an explainable alert."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    detector: str
    severity: int
    status: str
    title: str
    client_ip: str | None = None
    domain: str | None = None
    reasons: list[str]
    features: dict[str, Any]
