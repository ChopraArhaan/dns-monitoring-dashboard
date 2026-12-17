"""Search, detail, and streamed CSV/JSON export endpoints for DNS events."""

from __future__ import annotations

import csv
import fnmatch
import io
import json
from collections.abc import AsyncGenerator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.dns_event import DnsEvent
from app.schemas.analytics import DomainMatchMode, EventSearchResponse

router = APIRouter(prefix="/api/v1/events", tags=["events"])

MAX_SEARCH_DAYS = 30
EXPORT_ROW_CAP = 10_000
SAFE_PATTERN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_*?^$")


def _build_safe_domain_matcher(pattern: str) -> Callable[[str], bool]:
    """Build a linear-time, ReDoS-free domain pattern matcher (anchors ^/$ and globs */?)."""
    if len(pattern) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Domain pattern exceeds 128 character safety limit",
        )
    if any(ch not in SAFE_PATTERN_CHARS for ch in pattern):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported pattern character; allowed: a-z, 0-9, . - _ * ? ^ $",
        )

    anchored_start = pattern.startswith("^")
    anchored_end = pattern.endswith("$")
    core = pattern[1:] if anchored_start else pattern
    core = core[:-1] if anchored_end and core.endswith("$") else core

    if "*" in core or "?" in core:
        glob_pat = f"{'' if anchored_start else '*'}{core}{'' if anchored_end else '*'}"
        return lambda value: fnmatch.fnmatchcase(value.lower(), glob_pat)

    if anchored_start and anchored_end:
        return lambda value: value.lower() == core
    if anchored_start:
        return lambda value: value.lower().startswith(core)
    if anchored_end:
        return lambda value: value.lower().endswith(core)
    return lambda value: core in value.lower()


def _serialize_event(ev: DnsEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "event_id": ev.event_id,
        "timestamp": ev.timestamp.isoformat(),
        "client_ip": ev.client_ip,
        "client_port": ev.client_port,
        "server_ip": ev.server_ip,
        "server_port": ev.server_port,
        "qname": ev.qname,
        "qname_raw": ev.qname_raw,
        "qname_norm": ev.qname_norm,
        "qtype": ev.qtype,
        "rcode": ev.rcode,
        "txid": ev.txid,
        "protocol": ev.protocol,
        "latency_ms": ev.latency_ms,
        "answers": ev.answers or [],
        "flags": ev.flags or {},
        "edns0": ev.edns0,
        "packet_size": ev.packet_size,
        "ttl_min": ev.ttl_min,
        "status": ev.status,
        "sensor_id": ev.sensor_id,
    }


def _build_filtered_query(
    *,
    client_ip: str | None,
    domain: str | None,
    domain_match: DomainMatchMode,
    qtype: str | None,
    rcode: str | None,
    min_latency_ms: float | None,
    max_latency_ms: float | None,
    start_time: datetime | None,
    end_time: datetime | None,
) -> tuple[Any, Callable[[str], bool] | None]:
    now = datetime.now(UTC)
    effective_end = end_time or now
    effective_start = start_time or (effective_end - timedelta(hours=24))
    if effective_start.tzinfo is None:
        effective_start = effective_start.replace(tzinfo=UTC)
    if effective_end.tzinfo is None:
        effective_end = effective_end.replace(tzinfo=UTC)

    if effective_end < effective_start:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="end_time must be >= start_time",
        )
    if (effective_end - effective_start) > timedelta(days=MAX_SEARCH_DAYS):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Time window cannot exceed {MAX_SEARCH_DAYS} days",
        )

    stmt = select(DnsEvent).where(
        DnsEvent.timestamp >= effective_start,
        DnsEvent.timestamp <= effective_end,
    )
    if client_ip:
        stmt = stmt.where(DnsEvent.client_ip == client_ip.strip())
    if qtype:
        stmt = stmt.where(DnsEvent.qtype == qtype.strip().upper())
    if rcode:
        stmt = stmt.where(DnsEvent.rcode == rcode.strip().upper())
    if min_latency_ms is not None:
        stmt = stmt.where(DnsEvent.latency_ms >= min_latency_ms)
    if max_latency_ms is not None:
        stmt = stmt.where(DnsEvent.latency_ms <= max_latency_ms)

    domain_matcher: Callable[[str], bool] | None = None
    if domain:
        clean_dom = domain.strip().lower()
        if domain_match == "exact":
            stmt = stmt.where(DnsEvent.qname_norm == clean_dom)
        elif domain_match == "prefix":
            stmt = stmt.where(DnsEvent.qname_norm.startswith(clean_dom))
        else:
            domain_matcher = _build_safe_domain_matcher(clean_dom)

    return stmt.order_by(DnsEvent.timestamp.desc()), domain_matcher


@router.get("/search", response_model=EventSearchResponse)
async def search_events(
    client_ip: str | None = Query(default=None),
    domain: str | None = Query(default=None),
    domain_match: DomainMatchMode = Query(default="prefix"),
    qtype: str | None = Query(default=None),
    rcode: str | None = Query(default=None),
    min_latency_ms: float | None = Query(default=None, ge=0.0),
    max_latency_ms: float | None = Query(default=None, ge=0.0),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> EventSearchResponse:
    """Search DNS events with parameterized filters and enforced limits."""
    stmt, domain_matcher = _build_filtered_query(
        client_ip=client_ip,
        domain=domain,
        domain_match=domain_match,
        qtype=qtype,
        rcode=rcode,
        min_latency_ms=min_latency_ms,
        max_latency_ms=max_latency_ms,
        start_time=start_time,
        end_time=end_time,
    )

    if domain_matcher is not None:
        # Safe bounded linear-time pattern evaluation over capped window
        candidates = (await db.execute(stmt.limit(EXPORT_ROW_CAP))).scalars().all()
        matched = [ev for ev in candidates if domain_matcher(ev.qname_norm or ev.qname)]
        total = len(matched)
        page = matched[offset : offset + limit]
        return EventSearchResponse(
            items=[_serialize_event(ev) for ev in page],
            total=total,
            limit=limit,
            offset=offset,
        )

    count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
    total = int((await db.execute(count_stmt)).scalar_one() or 0)
    rows = (await db.execute(stmt.limit(limit).offset(offset))).scalars().all()
    return EventSearchResponse(
        items=[_serialize_event(ev) for ev in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/export")
async def export_events(
    fmt: Literal["csv", "json"] = Query(default="csv", alias="format"),
    client_ip: str | None = Query(default=None),
    domain: str | None = Query(default=None),
    domain_match: DomainMatchMode = Query(default="prefix"),
    qtype: str | None = Query(default=None),
    rcode: str | None = Query(default=None),
    min_latency_ms: float | None = Query(default=None, ge=0.0),
    max_latency_ms: float | None = Query(default=None, ge=0.0),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> StreamingResponse:
    """Stream filtered DNS events as CSV or JSON with a hard row cap."""
    stmt, domain_matcher = _build_filtered_query(
        client_ip=client_ip,
        domain=domain,
        domain_match=domain_match,
        qtype=qtype,
        rcode=rcode,
        min_latency_ms=min_latency_ms,
        max_latency_ms=max_latency_ms,
        start_time=start_time,
        end_time=end_time,
    )

    rows = (await db.execute(stmt.limit(EXPORT_ROW_CAP + 1))).scalars().all()
    if domain_matcher is not None:
        rows = [ev for ev in rows if domain_matcher(ev.qname_norm or ev.qname)]

    truncated = len(rows) > EXPORT_ROW_CAP
    capped = rows[:EXPORT_ROW_CAP]

    headers = {
        "X-Export-Truncated": "true" if truncated else "false",
        "X-Export-Row-Cap": str(EXPORT_ROW_CAP),
        "Content-Disposition": f'attachment; filename="dns_events.{fmt}"',
    }

    if fmt == "json":

        async def json_stream() -> AsyncGenerator[str, None]:
            yield (
                f'{{"truncated": {str(truncated).lower()}, '
                f'"row_cap": {EXPORT_ROW_CAP}, "items": [\n'
            )
            for idx, ev in enumerate(capped):
                prefix = ",\n" if idx > 0 else ""
                yield prefix + json.dumps(_serialize_event(ev))
            yield "\n]}\n"

        return StreamingResponse(json_stream(), media_type="application/json", headers=headers)

    async def csv_stream() -> AsyncGenerator[str, None]:
        buf = io.StringIO()
        writer = csv.writer(buf)
        if truncated:
            yield f"# TRUNCATED: output capped at {EXPORT_ROW_CAP} rows\n"
        writer.writerow(
            [
                "event_id",
                "timestamp",
                "client_ip",
                "qname_norm",
                "qtype",
                "rcode",
                "protocol",
                "latency_ms",
                "status",
                "sensor_id",
            ]
        )
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)

        for ev in capped:
            writer.writerow(
                [
                    ev.event_id,
                    ev.timestamp.isoformat(),
                    ev.client_ip,
                    ev.qname_norm or ev.qname,
                    ev.qtype,
                    ev.rcode,
                    ev.protocol,
                    ev.latency_ms if ev.latency_ms is not None else "",
                    ev.status,
                    ev.sensor_id,
                ]
            )
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

    return StreamingResponse(csv_stream(), media_type="text/csv", headers=headers)


@router.get("/{event_id}")
async def get_event_detail(
    event_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Retrieve full details for a single DNS event."""
    ev = (
        await db.execute(select(DnsEvent).where(DnsEvent.event_id == event_id))
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return _serialize_event(ev)
