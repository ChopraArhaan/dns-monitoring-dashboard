"""Search, detail, and streamed CSV/JSON export endpoints for DNS events."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import AsyncGenerator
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
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize CSV formula injection (CWE-1236) on string cells."""
    if not isinstance(value, str):
        return value
    if value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def _escape_like(text: str) -> str:
    """Escape SQL LIKE wildcards (\\, %, _) for literal matching."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _pattern_to_sql_like(pattern: str) -> str:
    """Validate pattern and translate anchors (^/$) and globs (*, ?) to SQL LIKE."""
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

    escaped_parts: list[str] = []
    for ch in core:
        if ch == "*":
            escaped_parts.append("%")
        elif ch == "?":
            escaped_parts.append("_")
        elif ch in ("\\", "%", "_"):
            escaped_parts.append("\\" + ch)
        else:
            escaped_parts.append(ch)

    like_body = "".join(escaped_parts)
    prefix = "" if anchored_start else "%"
    suffix = "" if anchored_end else "%"
    return f"{prefix}{like_body}{suffix}"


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


def _build_filter_conditions(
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
) -> list[Any]:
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

    conditions: list[Any] = [
        DnsEvent.timestamp >= effective_start,
        DnsEvent.timestamp <= effective_end,
    ]
    if client_ip:
        conditions.append(DnsEvent.client_ip == client_ip.strip())
    if qtype:
        conditions.append(DnsEvent.qtype == qtype.strip().upper())
    if rcode:
        conditions.append(DnsEvent.rcode == rcode.strip().upper())
    if min_latency_ms is not None:
        conditions.append(DnsEvent.latency_ms >= min_latency_ms)
    if max_latency_ms is not None:
        conditions.append(DnsEvent.latency_ms <= max_latency_ms)

    if domain:
        clean_dom = domain.strip().lower()
        if domain_match == "exact":
            conditions.append(DnsEvent.qname_norm == clean_dom)
        elif domain_match == "prefix":
            like_expr = f"{_escape_like(clean_dom)}%"
            conditions.append(DnsEvent.qname_norm.like(like_expr, escape="\\"))
        else:
            like_expr = _pattern_to_sql_like(clean_dom)
            conditions.append(DnsEvent.qname_norm.like(like_expr, escape="\\"))

    return conditions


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
) -> Any:
    conditions = _build_filter_conditions(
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
    return select(DnsEvent).where(*conditions).order_by(DnsEvent.timestamp.desc())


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
    """Search DNS events with parameterized SQL filters and enforced limits."""
    conditions = _build_filter_conditions(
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
    stmt = (
        select(DnsEvent)
        .where(*conditions)
        .order_by(DnsEvent.timestamp.desc())
        .limit(limit)
        .offset(offset)
    )
    rows = (await db.execute(stmt)).scalars().all()
    if offset == 0 and len(rows) < limit:
        total = len(rows)
    else:
        count_stmt = select(func.count()).select_from(DnsEvent).where(*conditions)
        total = int((await db.execute(count_stmt)).scalar_one() or 0)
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
    """Stream filtered DNS events as CSV (formula-safe) or JSON with a hard row cap."""
    stmt = _build_filtered_query(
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
                    sanitize_csv_cell(ev.event_id),
                    ev.timestamp.isoformat(),
                    sanitize_csv_cell(ev.client_ip),
                    sanitize_csv_cell(ev.qname_norm or ev.qname),
                    sanitize_csv_cell(ev.qtype),
                    sanitize_csv_cell(ev.rcode),
                    sanitize_csv_cell(ev.protocol),
                    ev.latency_ms if ev.latency_ms is not None else "",
                    sanitize_csv_cell(ev.status),
                    sanitize_csv_cell(ev.sensor_id),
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
