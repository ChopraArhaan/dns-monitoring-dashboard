"""Partition management, retention enforcement, and rollup aggregation jobs."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import delete, select, text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.alert import Alert
from app.models.dns_event import DnsEvent
from app.models.rollup import DnsRollup1h, DnsRollup1m

logger = logging.getLogger("dns_api.maintenance")


def _percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(idx, len(sorted_vals) - 1))
    return round(sorted_vals[idx], 3)


async def ensure_partitions(session: AsyncSession, days_ahead: int = 7) -> list[str]:
    """Create daily PostgreSQL child partitions for dns_events for today + days_ahead."""
    bind = session.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return []

    created: list[str] = []
    today = datetime.now(UTC).date()
    for offset in range(days_ahead + 1):
        day = today + timedelta(days=offset)
        next_day = day + timedelta(days=1)
        part_name = f"dns_events_{day.strftime('%Y_%m_%d')}"
        sql = (
            f"CREATE TABLE IF NOT EXISTS {part_name} "
            f"PARTITION OF dns_events "
            f"FOR VALUES FROM ('{day.isoformat()}') TO ('{next_day.isoformat()}')"
        )
        await session.execute(text(sql))
        created.append(part_name)
    await session.commit()
    return created


async def enforce_retention(
    session: AsyncSession,
    *,
    events_days: int = 30,
    alerts_days: int = 90,
    rollups_days: int = 180,
) -> dict[str, int]:
    """Drop expired PostgreSQL partitions or delete expired rows per retention policy."""
    now = datetime.now(UTC)
    events_cutoff = now - timedelta(days=events_days)
    alerts_cutoff = now - timedelta(days=alerts_days)
    rollups_cutoff = now - timedelta(days=rollups_days)

    bind = session.get_bind()
    dialect = bind.dialect.name if bind is not None else "sqlite"
    dropped_partitions = 0
    deleted_events = 0

    if dialect == "postgresql":
        rows = (
            (
                await session.execute(
                    text(
                        "SELECT tablename FROM pg_tables "
                        "WHERE schemaname = 'public' AND tablename LIKE 'dns_events_%'"
                    )
                )
            )
            .scalars()
            .all()
        )
        cutoff_date = events_cutoff.date()
        for tbl in rows:
            if tbl == "dns_events_default":
                continue
            parts = tbl.removeprefix("dns_events_").split("_")
            if len(parts) == 3 and all(p.isdigit() for p in parts):
                part_date = datetime(int(parts[0]), int(parts[1]), int(parts[2]), tzinfo=UTC).date()
                if part_date < cutoff_date:
                    await session.execute(text(f"DROP TABLE IF EXISTS {tbl}"))
                    dropped_partitions += 1
    else:
        res_ev = cast(
            CursorResult[Any],
            await session.execute(
                delete(DnsEvent)
                .where(DnsEvent.timestamp < events_cutoff)
                .execution_options(synchronize_session=False)
            ),
        )
        deleted_events = int(res_ev.rowcount or 0)

    res_al = cast(
        CursorResult[Any],
        await session.execute(
            delete(Alert)
            .where(Alert.created_at < alerts_cutoff)
            .execution_options(synchronize_session=False)
        ),
    )
    res_r1m = cast(
        CursorResult[Any],
        await session.execute(
            delete(DnsRollup1m)
            .where(DnsRollup1m.bucket_start < rollups_cutoff)
            .execution_options(synchronize_session=False)
        ),
    )
    res_r1h = cast(
        CursorResult[Any],
        await session.execute(
            delete(DnsRollup1h)
            .where(DnsRollup1h.bucket_start < rollups_cutoff)
            .execution_options(synchronize_session=False)
        ),
    )
    await session.commit()

    return {
        "dropped_partitions": dropped_partitions,
        "deleted_events": deleted_events,
        "deleted_alerts": int(res_al.rowcount or 0),
        "deleted_rollups": int((res_r1m.rowcount or 0) + (res_r1h.rowcount or 0)),
    }


async def compute_rollups(
    session: AsyncSession,
    *,
    granularity: str = "1m",
    lookback_minutes: int = 60,
) -> int:
    """Aggregate recent dns_events into 1m or 1h rollup buckets."""
    since = datetime.now(UTC) - timedelta(minutes=lookback_minutes)
    rows = (
        (await session.execute(select(DnsEvent).where(DnsEvent.timestamp >= since))).scalars().all()
    )

    if not rows:
        return 0

    buckets: dict[datetime, list[DnsEvent]] = {}
    for ev in rows:
        ts = ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=UTC)
        if granularity == "1h":
            bucket_ts = ts.replace(minute=0, second=0, microsecond=0)
        else:
            bucket_ts = ts.replace(second=0, microsecond=0)
        buckets.setdefault(bucket_ts, []).append(ev)

    model_cls = DnsRollup1h if granularity == "1h" else DnsRollup1m
    written = 0

    for bucket_ts, evs in sorted(buckets.items()):
        latencies = sorted(e.latency_ms for e in evs if e.latency_ms is not None)
        nx_count = sum(1 for e in evs if e.rcode == "NXDOMAIN")
        domain_counts = Counter(e.qname_norm or e.qname for e in evs).most_common(10)
        client_counts = Counter(e.client_ip for e in evs).most_common(10)

        await session.execute(delete(model_cls).where(model_cls.bucket_start == bucket_ts))
        session.add(
            model_cls(
                bucket_start=bucket_ts,
                qtype="ALL",
                rcode="ALL",
                event_count=len(evs),
                nxdomain_count=nx_count,
                p50_latency_ms=_percentile(latencies, 50),
                p95_latency_ms=_percentile(latencies, 95),
                p99_latency_ms=_percentile(latencies, 99),
                top_domains=[{"domain": d, "count": c} for d, c in domain_counts],
                top_clients=[{"client_ip": ip, "count": c} for ip, c in client_counts],
            )
        )
        written += 1

    await session.commit()
    return written


class MaintenanceScheduler:
    """Periodic background scheduler for partitions, rollups, and retention."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        interval_s: float = 60.0,
        events_days: int = 30,
        alerts_days: int = 90,
        rollups_days: int = 180,
    ) -> None:
        self._session_factory = session_factory
        self._interval_s = max(1.0, interval_s)
        self._events_days = events_days
        self._alerts_days = alerts_days
        self._rollups_days = rollups_days
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self.runs: int = 0

    async def run_once(self) -> None:
        """Execute one full maintenance cycle (partitions, rollups, retention)."""
        async with self._session_factory() as session:
            await ensure_partitions(session, days_ahead=7)
            await compute_rollups(session, granularity="1m", lookback_minutes=60)
            await compute_rollups(session, granularity="1h", lookback_minutes=120)
            await enforce_retention(
                session,
                events_days=self._events_days,
                alerts_days=self._alerts_days,
                rollups_days=self._rollups_days,
            )
        self.runs += 1

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self.run_once()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.exception("Maintenance cycle failed: %s", exc)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._interval_s)

    def start(self) -> None:
        """Start the background maintenance loop."""
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        """Stop the background maintenance loop gracefully."""
        self._stop_event.set()
        if self._task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
