"""Pydantic schemas for analytics, search, and saved views."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class RollupBucketOut(BaseModel):
    """Single time-series bucket from dns_rollups_1m / dns_rollups_1h."""

    bucket_start: datetime
    event_count: int
    nxdomain_count: int
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None
    p99_latency_ms: float | None = None


class CountItem(BaseModel):
    """Key-count pair for distributions and top lists."""

    key: str
    count: int


class OverviewAnalyticsResponse(BaseModel):
    """Response schema for `/api/v1/analytics/overview`."""

    range: str
    interval: str
    total_queries: int
    unique_clients: int
    unique_domains: int
    nxdomain_count: int
    nxdomain_rate: float
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None
    p99_latency_ms: float | None = None
    top_domains: list[CountItem]
    top_clients: list[CountItem]
    top_tlds: list[CountItem]
    qtype_distribution: list[CountItem]
    rcode_distribution: list[CountItem]
    series: list[RollupBucketOut]
    geo_available: bool = False
    geo_asn: list[CountItem] = Field(default_factory=list)


class EventSearchResponse(BaseModel):
    """Paginated search result for `/api/v1/events/search`."""

    items: list[dict[str, Any]]
    total: int
    limit: int
    offset: int


class SavedViewCreate(BaseModel):
    """Request schema to create a saved filter view."""

    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=255)
    filters: dict[str, Any] = Field(default_factory=dict)


class SavedViewRead(BaseModel):
    """Response schema for a saved filter view."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None = None
    filters: dict[str, Any]
    created_at: datetime


DomainMatchMode = Literal["exact", "prefix", "regex"]
