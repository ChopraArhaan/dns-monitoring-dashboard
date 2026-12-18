"""Async bounded-queue ingestion service with batched idempotent DB writes."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.client import Client
from app.models.dns_event import DnsEvent
from app.services.stream import StreamBroadcaster

logger = logging.getLogger("dns_api.ingestion")


@dataclass
class PipelineMetrics:
    """Thread/task-safe counters for the async ingestion pipeline."""

    received: int = 0
    parsed: int = 0
    dropped: int = 0
    inserted: int = 0
    deduplicated: int = 0
    errors: int = 0
    last_flush_ts: float = field(default_factory=time.time)
    last_lag_seconds: float = 0.0


class IngestionService:
    """Decouples HTTP ingestion from PostgreSQL via a bounded asyncio.Queue."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        queue_maxsize: int = 10_000,
        batch_size: int = 200,
        flush_interval_s: float = 1.0,
        broadcaster: StreamBroadcaster | None = None,
        detection_worker: Any | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=max(1, queue_maxsize))
        self._batch_size = max(1, batch_size)
        self._flush_interval_s = max(0.05, flush_interval_s)
        self._broadcaster = broadcaster
        self._detection_worker = detection_worker
        self.metrics = PipelineMetrics()
        self._worker_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    @property
    def queue_depth(self) -> int:
        """Current number of queued events."""
        return self._queue.qsize()

    @property
    def queue_maxsize(self) -> int:
        """Maximum queue capacity before backpressure drops."""
        return self._queue.maxsize

    def enqueue_batch(self, items: list[dict[str, Any]]) -> tuple[int, int]:
        """Push validated event dicts into the bounded queue."""
        accepted = 0
        dropped = 0
        self.metrics.received += len(items)
        for item in items:
            try:
                self._queue.put_nowait(item)
                self.metrics.parsed += 1
                accepted += 1
            except asyncio.QueueFull:
                self.metrics.dropped += 1
                dropped += 1
        if accepted > 0:
            accepted_items = items[:accepted]
            if self._broadcaster is not None:
                self._broadcaster.publish(accepted_items)
            if self._detection_worker is not None:
                self._detection_worker.enqueue_events(accepted_items)
        return accepted, dropped

    async def flush_once(self) -> int:
        """Drain up to batch_size items from the queue and bulk-insert into DB."""
        batch: list[dict[str, Any]] = []
        while len(batch) < self._batch_size:
            try:
                batch.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break

        if not batch:
            return 0

        now = datetime.now(UTC)
        try:
            async with self._session_factory() as session:
                inserted_count = await self._bulk_insert(session, batch)
                await session.commit()
            dedup = len(batch) - inserted_count
            self.metrics.inserted += inserted_count
            self.metrics.deduplicated += max(0, dedup)
            self.metrics.last_flush_ts = time.time()

            # Compute lag from newest event timestamp in batch
            latest_ts = max(
                (
                    item["timestamp"]
                    for item in batch
                    if isinstance(item.get("timestamp"), datetime)
                ),
                default=now,
            )
            if latest_ts.tzinfo is None:
                latest_ts = latest_ts.replace(tzinfo=UTC)
            self.metrics.last_lag_seconds = max(0.0, round((now - latest_ts).total_seconds(), 3))
            return inserted_count
        except Exception as exc:
            self.metrics.errors += 1
            logger.exception("Bulk insert failed for batch of %d events: %s", len(batch), exc)
            return 0
        finally:
            for _ in batch:
                self._queue.task_done()

    async def _bulk_insert(self, session: AsyncSession, batch: list[dict[str, Any]]) -> int:
        """Idempotent bulk insert using dialect-appropriate ON CONFLICT DO NOTHING."""
        bind = session.get_bind()
        dialect = bind.dialect.name if bind is not None else "postgresql"

        stmt: Any
        if dialect == "postgresql":
            stmt = (
                pg_insert(DnsEvent)
                .values(batch)
                .on_conflict_do_nothing(index_elements=["event_id", "timestamp"])
            )
        else:
            stmt = (
                sqlite_insert(DnsEvent)
                .values(batch)
                .on_conflict_do_nothing(index_elements=["event_id"])
            )

        result = cast(CursorResult[Any], await session.execute(stmt))
        inserted = int(result.rowcount or 0) if result.rowcount is not None else len(batch)

        # Upsert client counts
        client_counts: dict[str, int] = defaultdict(int)
        for item in batch:
            client_counts[str(item["client_ip"])] += 1

        now = datetime.now(UTC)
        for cip, cnt in client_counts.items():
            c_stmt: Any
            if dialect == "postgresql":
                c_stmt = (
                    pg_insert(Client)
                    .values(ip_address=cip, first_seen=now, last_seen=now, query_count=cnt)
                    .on_conflict_do_update(
                        index_elements=["ip_address"],
                        set_={
                            "last_seen": now,
                            "query_count": Client.query_count + cnt,
                        },
                    )
                )
            else:
                c_stmt = (
                    sqlite_insert(Client)
                    .values(ip_address=cip, first_seen=now, last_seen=now, query_count=cnt)
                    .on_conflict_do_update(
                        index_elements=["ip_address"],
                        set_={
                            "last_seen": now,
                            "query_count": Client.query_count + cnt,
                        },
                    )
                )
            await session.execute(c_stmt)

        return inserted

    async def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if self._queue.empty():
                    await asyncio.sleep(self._flush_interval_s)
                await self.flush_once()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.metrics.errors += 1
                logger.exception("Ingestion worker loop error: %s", exc)
                await asyncio.sleep(0.5)

        # Drain remaining queued items on shutdown
        while not self._queue.empty():
            await self.flush_once()

    def start(self) -> None:
        """Start the background worker task."""
        if self._worker_task is None or self._worker_task.done():
            self._stop_event.clear()
            self._worker_task = asyncio.create_task(self._worker_loop())

    async def stop(self) -> None:
        """Gracefully stop the worker and flush remaining events."""
        self._stop_event.set()
        if self._worker_task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker_task
            self._worker_task = None

    def status_dict(self) -> dict[str, Any]:
        """Return pipeline status dictionary."""
        return {
            "queue_depth": self.queue_depth,
            "queue_maxsize": self.queue_maxsize,
            "received": self.metrics.received,
            "parsed": self.metrics.parsed,
            "dropped": self.metrics.dropped,
            "inserted": self.metrics.inserted,
            "deduplicated": self.metrics.deduplicated,
            "errors": self.metrics.errors,
            "lag_seconds": self.metrics.last_lag_seconds,
        }

    def prometheus_metrics(self) -> str:
        """Render Prometheus text exposition metrics."""
        m = self.metrics
        lines = [
            "# HELP dns_events_received_total Total DNS events received by ingestion API",
            "# TYPE dns_events_received_total counter",
            f"dns_events_received_total {m.received}",
            "# HELP dns_events_parsed_total Total DNS events validated and queued",
            "# TYPE dns_events_parsed_total counter",
            f"dns_events_parsed_total {m.parsed}",
            "# HELP dns_events_dropped_total Total DNS events dropped due to queue backpressure",
            "# TYPE dns_events_dropped_total counter",
            f"dns_events_dropped_total {m.dropped}",
            "# HELP dns_events_inserted_total Total DNS events inserted into storage",
            "# TYPE dns_events_inserted_total counter",
            f"dns_events_inserted_total {m.inserted}",
            "# HELP dns_events_deduplicated_total Total duplicate DNS events skipped",
            "# TYPE dns_events_deduplicated_total counter",
            f"dns_events_deduplicated_total {m.deduplicated}",
            "# HELP dns_ingest_queue_depth Current events waiting in ingestion queue",
            "# TYPE dns_ingest_queue_depth gauge",
            f"dns_ingest_queue_depth {self.queue_depth}",
            "# HELP dns_ingest_lag_seconds Lag in seconds of latest flushed batch",
            "# TYPE dns_ingest_lag_seconds gauge",
            f"dns_ingest_lag_seconds {m.last_lag_seconds}",
        ]
        return "\n".join(lines) + "\n"
