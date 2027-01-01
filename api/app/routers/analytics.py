"""Overview KPIs and rollup-backed analytics endpoints."""

from __future__ import annotations

import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.dns_event import DnsEvent
from app.models.rollup import DnsRollup1h, DnsRollup1m
from app.schemas.analytics import CountItem, OverviewAnalyticsResponse, RollupBucketOut
from app.services.maintenance import compute_rollups

router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"])

_OVERVIEW_CACHE: dict[tuple[str, str, int], tuple[float, OverviewAnalyticsResponse]] = {}
_OVERVIEW_CACHE_TTL_S = 5.0

RANGE_MAP: dict[str, timedelta] = {
    "15m": timedelta(minutes=15),
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}


def _extract_tld(domain: str) -> str:
    parts = [p for p in domain.strip(".").lower().split(".") if p]
    return parts[-1] if parts else "unknown"


def _percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(idx, len(sorted_vals) - 1))
    return round(sorted_vals[idx], 3)


@router.get("/overview", response_model=OverviewAnalyticsResponse)
async def get_overview(
    time_range: Literal["15m", "1h", "6h", "24h", "7d"] = Query(default="1h", alias="range"),
    interval: Literal["1m", "1h"] = Query(default="1m"),
    limit: int = Query(default=10, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
) -> OverviewAnalyticsResponse:
    """Return overview KPIs, distributions, and rollup-backed time-series."""
    bind = db.get_bind()
    is_pg = bind is not None and bind.dialect.name == "postgresql"
    cache_key = (time_range, interval, limit)
    if is_pg:
        cached = _OVERVIEW_CACHE.get(cache_key)
        if cached is not None and (time.monotonic() - cached[0]) < _OVERVIEW_CACHE_TTL_S:
            return cached[1]

    now = datetime.now(UTC)
    since = now - RANGE_MAP[time_range]

    # Ensure recent rollups exist if events were just ingested
    rollup_model: Any = DnsRollup1h if interval == "1h" else DnsRollup1m
    rollup_rows = (
        (
            await db.execute(
                select(rollup_model)
                .where(rollup_model.bucket_start >= since)
                .order_by(rollup_model.bucket_start.asc())
            )
        )
        .scalars()
        .all()
    )

    if not rollup_rows:
        lookback_mins = int(RANGE_MAP[time_range].total_seconds() // 60) + 1
        await compute_rollups(db, granularity=interval, lookback_minutes=lookback_mins)
        rollup_rows = (
            (
                await db.execute(
                    select(rollup_model)
                    .where(rollup_model.bucket_start >= since)
                    .order_by(rollup_model.bucket_start.asc())
                )
            )
            .scalars()
            .all()
        )

    series = [
        RollupBucketOut(
            bucket_start=r.bucket_start,
            event_count=r.event_count,
            nxdomain_count=r.nxdomain_count,
            p50_latency_ms=r.p50_latency_ms,
            p95_latency_ms=r.p95_latency_ms,
            p99_latency_ms=r.p99_latency_ms,
        )
        for r in rollup_rows
    ]

    # Collapse KPI scalar counts into a single SQL scan instead of 3 separate passes.
    kpi_row = (
        await db.execute(
            select(
                func.count(DnsEvent.id),
                func.count(func.distinct(DnsEvent.client_ip)),
                func.count(func.distinct(DnsEvent.qname_norm)),
            ).where(DnsEvent.timestamp >= since)
        )
    ).one()
    total_queries = int(kpi_row[0] or 0)
    unique_clients = int(kpi_row[1] or 0)
    unique_domains = int(kpi_row[2] or 0)

    qtype_rows = (
        await db.execute(
            select(DnsEvent.qtype, func.count(DnsEvent.id))
            .where(DnsEvent.timestamp >= since)
            .group_by(DnsEvent.qtype)
            .order_by(func.count(DnsEvent.id).desc())
        )
    ).all()
    rcode_rows = (
        await db.execute(
            select(DnsEvent.rcode, func.count(DnsEvent.id))
            .where(DnsEvent.timestamp >= since)
            .group_by(DnsEvent.rcode)
            .order_by(func.count(DnsEvent.id).desc())
        )
    ).all()

    nxdomain_count = sum(int(cnt) for rc, cnt in rcode_rows if rc == "NXDOMAIN")
    nxdomain_rate = round((nxdomain_count / total_queries) * 100.0, 2) if total_queries else 0.0

    top_domain_rows = (
        await db.execute(
            select(DnsEvent.qname_norm, func.count(DnsEvent.id))
            .where(DnsEvent.timestamp >= since)
            .group_by(DnsEvent.qname_norm)
            .order_by(func.count(DnsEvent.id).desc())
            .limit(limit)
        )
    ).all()
    top_client_rows = (
        await db.execute(
            select(DnsEvent.client_ip, func.count(DnsEvent.id))
            .where(DnsEvent.timestamp >= since)
            .group_by(DnsEvent.client_ip)
            .order_by(func.count(DnsEvent.id).desc())
            .limit(limit)
        )
    ).all()

    tld_counter: Counter[str] = Counter()
    for dom, cnt in top_domain_rows:
        tld_counter[_extract_tld(str(dom))] += int(cnt)

    if is_pg:
        pct_row = (
            await db.execute(
                select(
                    func.percentile_cont(0.5).within_group(DnsEvent.latency_ms),
                    func.percentile_cont(0.95).within_group(DnsEvent.latency_ms),
                    func.percentile_cont(0.99).within_group(DnsEvent.latency_ms),
                ).where(DnsEvent.timestamp >= since, DnsEvent.latency_ms.is_not(None))
            )
        ).one()
        p50_ms = round(float(pct_row[0]), 3) if pct_row[0] is not None else None
        p95_ms = round(float(pct_row[1]), 3) if pct_row[1] is not None else None
        p99_ms = round(float(pct_row[2]), 3) if pct_row[2] is not None else None
    else:
        latencies = sorted(
            float(val)
            for val in (
                await db.execute(
                    select(DnsEvent.latency_ms)
                    .where(DnsEvent.timestamp >= since, DnsEvent.latency_ms.is_not(None))
                    .limit(10_000)
                )
            )
            .scalars()
            .all()
            if val is not None
        )
        p50_ms = _percentile(latencies, 50)
        p95_ms = _percentile(latencies, 95)
        p99_ms = _percentile(latencies, 99)

    resp = OverviewAnalyticsResponse(
        range=time_range,
        interval=interval,
        total_queries=total_queries,
        unique_clients=unique_clients,
        unique_domains=unique_domains,
        nxdomain_count=nxdomain_count,
        nxdomain_rate=nxdomain_rate,
        p50_latency_ms=p50_ms,
        p95_latency_ms=p95_ms,
        p99_latency_ms=p99_ms,
        top_domains=[CountItem(key=str(d), count=int(c)) for d, c in top_domain_rows],
        top_clients=[CountItem(key=str(ip), count=int(c)) for ip, c in top_client_rows],
        top_tlds=[CountItem(key=tld, count=cnt) for tld, cnt in tld_counter.most_common(limit)],
        qtype_distribution=[CountItem(key=str(qt), count=int(c)) for qt, c in qtype_rows],
        rcode_distribution=[CountItem(key=str(rc), count=int(c)) for rc, c in rcode_rows],
        series=series,
        geo_available=False,
        geo_asn=[],
    )
    if is_pg:
        _OVERVIEW_CACHE[cache_key] = (time.monotonic(), resp)
    return resp
