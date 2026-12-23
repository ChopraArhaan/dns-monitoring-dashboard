"""Passive-DNS idempotent upsert, domain/reverse-IP history & time-travel snapshots."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.dns_event import DnsEvent
from app.models.investigation import PassiveDnsRecord


async def upsert_passive_dns_batch(session: AsyncSession, events: list[dict[str, Any]]) -> int:
    """Batch-upsert (rrname, rrtype, rdata) passive-DNS triples idempotently."""
    aggregated: dict[tuple[str, str, str], dict[str, Any]] = {}
    for ev in events:
        rrname = str(ev.get("qname_norm") or ev.get("qname") or "").strip().lower().rstrip(".")
        if not rrname:
            continue
        raw_ts = ev.get("timestamp")
        if isinstance(raw_ts, datetime):
            ts = raw_ts if raw_ts.tzinfo else raw_ts.replace(tzinfo=UTC)
        elif isinstance(raw_ts, str):
            try:
                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                ts = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
            except ValueError:
                ts = datetime.now(UTC)
        else:
            ts = datetime.now(UTC)
        sensor_id = str(ev.get("sensor_id") or "local")[:64]

        for ans in ev.get("answers") or []:
            if not isinstance(ans, dict):
                continue
            rrtype = str(ans.get("rtype", "")).upper()[:16]
            rdata = str(ans.get("value", "")).strip()[:255]
            if not rrtype or not rdata:
                continue
            key = (rrname, rrtype, rdata)
            if key not in aggregated:
                aggregated[key] = {
                    "count": 1,
                    "first_seen": ts,
                    "last_seen": ts,
                    "sensor_id": sensor_id,
                }
            else:
                agg = aggregated[key]
                agg["count"] += 1
                if ts < agg["first_seen"]:
                    agg["first_seen"] = ts
                if ts > agg["last_seen"]:
                    agg["last_seen"] = ts

    for (rrname, rrtype, rdata), agg in aggregated.items():
        existing = (
            await session.execute(
                select(PassiveDnsRecord).where(
                    PassiveDnsRecord.rrname == rrname,
                    PassiveDnsRecord.rrtype == rrtype,
                    PassiveDnsRecord.rdata == rdata,
                )
            )
        ).scalar_one_or_none()
        if existing is None:
            session.add(
                PassiveDnsRecord(
                    rrname=rrname,
                    rrtype=rrtype,
                    rdata=rdata,
                    count=agg["count"],
                    first_seen=agg["first_seen"],
                    last_seen=agg["last_seen"],
                    sensor_id=agg["sensor_id"],
                )
            )
        else:
            existing.count += agg["count"]
            ex_first = (
                existing.first_seen
                if existing.first_seen.tzinfo
                else existing.first_seen.replace(tzinfo=UTC)
            )
            ex_last = (
                existing.last_seen
                if existing.last_seen.tzinfo
                else existing.last_seen.replace(tzinfo=UTC)
            )
            existing.first_seen = min(ex_first, agg["first_seen"])
            existing.last_seen = max(ex_last, agg["last_seen"])
            existing.sensor_id = agg["sensor_id"]

    await session.commit()
    return len(aggregated)


async def get_domain_passive_history(
    session: AsyncSession, domain: str, *, limit: int = 100
) -> list[dict[str, Any]]:
    """Return resolution change history for a domain."""
    norm = domain.strip().lower().rstrip(".")
    rows = (
        (
            await session.execute(
                select(PassiveDnsRecord)
                .where(PassiveDnsRecord.rrname == norm)
                .order_by(PassiveDnsRecord.last_seen.desc())
                .limit(min(500, max(1, limit)))
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "rrname": r.rrname,
            "rrtype": r.rrtype,
            "rdata": r.rdata,
            "count": r.count,
            "first_seen": r.first_seen.isoformat(),
            "last_seen": r.last_seen.isoformat(),
            "sensor_id": r.sensor_id,
        }
        for r in rows
    ]


async def get_reverse_ip_history(
    session: AsyncSession, ip_addr: str, *, limit: int = 100
) -> list[dict[str, Any]]:
    """Reverse passive-DNS lookup: IP -> domains seen resolving to it."""
    norm_ip = ip_addr.strip().lower()
    rows = (
        (
            await session.execute(
                select(PassiveDnsRecord)
                .where(PassiveDnsRecord.rdata == norm_ip)
                .order_by(PassiveDnsRecord.last_seen.desc())
                .limit(min(500, max(1, limit)))
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "rrname": r.rrname,
            "rrtype": r.rrtype,
            "rdata": r.rdata,
            "count": r.count,
            "first_seen": r.first_seen.isoformat(),
            "last_seen": r.last_seen.isoformat(),
            "sensor_id": r.sensor_id,
        }
        for r in rows
    ]


async def get_time_travel_snapshot(
    session: AsyncSession,
    *,
    at_time: datetime,
    window_minutes: int = 15,
    retention_events_days: int = 30,
) -> dict[str, Any]:
    """Return DNS activity snapshot around `at_time`, flagging retention boundaries."""
    target = at_time if at_time.tzinfo else at_time.replace(tzinfo=UTC)
    now = datetime.now(UTC)
    retention_cutoff = now - timedelta(days=retention_events_days)
    outside_retention = target < retention_cutoff

    half = timedelta(minutes=max(1, min(120, window_minutes)))
    start_ts = target - half
    end_ts = target + half

    events = (
        (
            await session.execute(
                select(DnsEvent)
                .where(DnsEvent.timestamp >= start_ts, DnsEvent.timestamp <= end_ts)
                .order_by(DnsEvent.timestamp.desc())
                .limit(1000)
            )
        )
        .scalars()
        .all()
    )
    open_alerts = (
        (
            await session.execute(
                select(Alert)
                .where(Alert.first_seen <= end_ts, Alert.last_seen >= start_ts)
                .order_by(Alert.severity.desc())
                .limit(50)
            )
        )
        .scalars()
        .all()
    )

    top_domains = Counter((e.qname_norm or e.qname) for e in events).most_common(10)
    top_clients = Counter(e.client_ip for e in events).most_common(10)

    return {
        "at_time": target.isoformat(),
        "window_start": start_ts.isoformat(),
        "window_end": end_ts.isoformat(),
        "outside_retention": outside_retention,
        "retention_cutoff": retention_cutoff.isoformat(),
        "event_count": len(events),
        "top_domains": [{"key": k, "count": v} for k, v in top_domains],
        "top_clients": [{"key": k, "count": v} for k, v in top_clients],
        "open_alerts": [
            {
                "id": a.id,
                "detector": a.detector_id or a.detector,
                "severity": a.severity,
                "title": a.title,
                "client_ip": a.client_ip,
                "domain": a.domain,
            }
            for a in open_alerts
        ],
    }
