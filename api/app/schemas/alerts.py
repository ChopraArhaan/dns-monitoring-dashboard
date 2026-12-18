"""Pydantic schemas for alerts, detectors, allowlists, and blocklists."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AlertStatus = Literal["new", "investigating", "resolved", "false_positive"]


class AlertDetailOut(BaseModel):
    """Full explainable alert schema."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    detector_id: str
    severity: int
    confidence: float
    status: str
    title: str
    client_ip: str | None = None
    domain: str | None = None
    reasons: list[str]
    features: dict[str, Any]
    evidence_event_ids: list[str]
    occurrence_count: int
    first_seen: datetime
    last_seen: datetime
    window_seconds: int
    mitre_technique: str | None = None
    updated_by: str | None = None
    updated_at: datetime | None = None


class AlertListResponse(BaseModel):
    """Paginated alerts list."""

    items: list[AlertDetailOut]
    total: int
    limit: int
    offset: int


class AlertSummaryResponse(BaseModel):
    """Overview alert KPIs."""

    total_open: int
    highest_severity: int
    by_status: dict[str, int]


class AlertStatusUpdate(BaseModel):
    """Update status of a single alert."""

    status: AlertStatus
    updated_by: str = Field(default="analyst", min_length=1, max_length=120)
    add_to_allowlist: bool = False
    allowlist_target: Literal["domain", "client_ip"] = "domain"


class BulkAlertStatusUpdate(BaseModel):
    """Bulk status update for multiple alert IDs."""

    alert_ids: list[int] = Field(min_length=1, max_length=200)
    status: AlertStatus
    updated_by: str = Field(default="analyst", min_length=1, max_length=120)


class DetectorConfigUpdate(BaseModel):
    """Update enabled flag or thresholds for a detector."""

    enabled: bool | None = None
    config: dict[str, Any] = Field(default_factory=dict)


class AllowlistCreate(BaseModel):
    """Create a new allowlist entry."""

    entry_type: Literal["domain", "client_ip", "cidr"]
    value: str = Field(min_length=1, max_length=255)
    reason: str | None = Field(default=None, max_length=255)


class AllowlistOut(BaseModel):
    """Allowlist entry response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    entry_type: str
    value: str
    reason: str | None = None
    created_at: datetime


class BlocklistImportRequest(BaseModel):
    """Import domains from text or hosts-format feed."""

    source: str = Field(default="custom-feed", min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=2_000_000)


class BlocklistImportResponse(BaseModel):
    """Result of importing a blocklist feed."""

    source: str
    imported: int
    skipped: int
