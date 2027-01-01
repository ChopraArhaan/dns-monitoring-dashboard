"""Async background detection worker consuming ingested events with dedup & cooldown."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession, async_sessionmaker

from app.detection.base import Finding
from app.detection.leader import LeaderElector
from app.detection.registry import DetectorRegistry
from app.models.alert import Alert
from app.models.brands import ProtectedBrand
from app.models.lists import AllowlistEntry, BlocklistEntry
from app.services.stream import StreamBroadcaster

logger = logging.getLogger("dns_api.detection")


@dataclass
class DetectionMetrics:
    """Operational counters for the detection worker."""

    processed: int = 0
    findings_emitted: int = 0
    alerts_created: int = 0
    alerts_deduplicated: int = 0
    dropped: int = 0
    errors: int = 0


class DetectionWorker:
    """Runs detectors asynchronously off the HTTP ingest path."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        registry: DetectorRegistry,
        broadcaster: StreamBroadcaster | None = None,
        queue_maxsize: int = 10_000,
        engine: AsyncEngine | None = None,
        leader_elector: LeaderElector | None = None,
    ) -> None:
        self._session_factory = session_factory
        self.registry = registry
        self._broadcaster = broadcaster
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=max(1, queue_maxsize))
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._engine = engine
        self._leader_elector = leader_elector
        self._leader_conn: AsyncConnection | None = None
        self.metrics = DetectionMetrics()

    @property
    def queue_depth(self) -> int:
        """Current events waiting in the detection queue."""
        return self._queue.qsize()

    def enqueue_events(self, events: list[dict[str, Any]]) -> int:
        """Push events to the detection queue without blocking HTTP ingestion."""
        accepted = 0
        for ev in events:
            try:
                self._queue.put_nowait(ev)
                accepted += 1
            except asyncio.QueueFull:
                self.metrics.dropped += 1
        return accepted

    async def sync_lists_from_db(self) -> None:
        """Refresh DB allowlist, blocklist, and protected-brand caches into the registry."""
        async with self._session_factory() as session:
            allow_rows = (
                await session.execute(select(AllowlistEntry.entry_type, AllowlistEntry.value))
            ).all()
            block_rows = (
                await session.execute(select(BlocklistEntry.domain, BlocklistEntry.source))
            ).all()
            brand_rows = (await session.execute(select(ProtectedBrand.domain))).scalars().all()
        self.registry.set_db_allowlist([(str(t), str(v)) for t, v in allow_rows])
        self.registry.set_blocklist({str(d).lower(): str(s) for d, s in block_rows})
        if brand_rows:
            self.registry.set_protected_brands([str(b) for b in brand_rows])

    async def process_one(self, event: dict[str, Any]) -> list[Alert]:
        """Evaluate one event across all detectors and persist/deduplicate alerts."""
        if not isinstance(event, dict):
            self.metrics.errors += 1
            return []

        findings: list[Finding] = []
        client_ip = str(event.get("client_ip") or "")
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        if not self.registry.is_allowlisted(client_ip, domain):
            for det_info in self.registry.list_detectors():
                det = self.registry.get_detector(det_info["id"])
                if det is None or not det.enabled:
                    continue
                try:
                    findings.extend(det.analyze(event, self.registry.state))
                except Exception as exc:
                    self.metrics.errors += 1
                    logger.exception("Detector %s failed on event: %s", det.metadata.id, exc)

        self.metrics.processed += 1
        if not findings:
            return []

        self.metrics.findings_emitted += len(findings)
        persisted = await self._persist_findings(findings)
        if persisted and self._broadcaster is not None:
            self._broadcaster.publish_alerts(
                [
                    {
                        "id": a.id,
                        "detector_id": a.detector_id,
                        "severity": a.severity,
                        "status": a.status,
                        "title": a.title,
                        "client_ip": a.client_ip,
                        "domain": a.domain,
                        "occurrence_count": a.occurrence_count,
                        "last_seen": a.last_seen.isoformat(),
                    }
                    for a in persisted
                ]
            )
        return persisted

    async def _persist_findings(self, findings: list[Finding]) -> list[Alert]:
        """Insert or deduplicate findings within cooldown_seconds."""
        cooldown = timedelta(seconds=max(0, self.registry.config.cooldown_seconds))
        now = datetime.now(UTC)
        cutoff = now - cooldown
        persisted: list[Alert] = []

        async with self._session_factory() as session:
            for f in findings:
                existing = (
                    await session.execute(
                        select(Alert)
                        .where(
                            Alert.dedup_key == f.dedup_key,
                            Alert.status.in_(["new", "investigating"]),
                            Alert.last_seen >= cutoff,
                        )
                        .order_by(Alert.last_seen.desc())
                        .limit(1)
                    )
                ).scalar_one_or_none()

                if existing is not None:
                    existing.occurrence_count += 1
                    existing.last_seen = now
                    existing.severity = max(existing.severity, f.severity)
                    existing.confidence = max(existing.confidence, f.confidence)
                    existing.reasons = f.reasons
                    existing.features = f.features
                    merged_ev = list(
                        dict.fromkeys([*(existing.evidence_event_ids or []), *f.evidence_event_ids])
                    )
                    existing.evidence_event_ids = merged_ev[-50:]
                    self.metrics.alerts_deduplicated += 1
                    persisted.append(existing)
                else:
                    alert = Alert(
                        created_at=now,
                        detector=f.detector_id,
                        detector_id=f.detector_id,
                        severity=f.severity,
                        confidence=f.confidence,
                        status="new",
                        title=f.title,
                        client_ip=f.client_ip,
                        domain=f.domain,
                        reasons=f.reasons,
                        features=f.features,
                        evidence_event_ids=f.evidence_event_ids[-50:],
                        dedup_key=f.dedup_key,
                        occurrence_count=1,
                        first_seen=now,
                        last_seen=now,
                        window_seconds=f.window_seconds,
                        mitre_technique=f.mitre_technique,
                    )
                    session.add(alert)
                    self.metrics.alerts_created += 1
                    persisted.append(alert)

            await session.commit()
            for a in persisted:
                await session.refresh(a)
        return persisted

    async def drain_once(self, max_items: int = 200) -> int:
        """Process up to max_items currently queued events (useful in tests)."""
        processed = 0
        while processed < max_items and not self._queue.empty():
            ev = self._queue.get_nowait()
            try:
                await self.process_one(ev)
                processed += 1
            finally:
                self._queue.task_done()
        return processed

    async def _ensure_leadership(self) -> bool:
        """Hold a session-scoped PostgreSQL advisory lock on a dedicated connection."""
        if self._leader_elector is None or self._engine is None:
            return True
        if self._engine.dialect.name != "postgresql":
            return True
        try:
            if self._leader_conn is None or self._leader_conn.closed:
                conn = await self._engine.connect()
                self._leader_conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            res = await self._leader_conn.execute(
                text("SELECT pg_try_advisory_lock(:id)"), {"id": self._leader_elector.lock_id}
            )
            won = bool(res.scalar_one())
            was_leader = self._leader_elector._is_leader
            if won and not was_leader:
                self._leader_elector._fencing_token += 1
                self._leader_elector._acquired_at = time.time()
                logger.info(
                    "Acquired detector leadership: instance=%s token=%d",
                    self._leader_elector.instance_id,
                    self._leader_elector._fencing_token,
                )
            elif not won:
                self._leader_elector._acquired_at = None
            self._leader_elector._is_leader = won
            return won
        except Exception as exc:
            logger.warning("Leader election check failed: %s", exc)
            self._leader_elector._is_leader = False
            if self._leader_conn is not None:
                with contextlib.suppress(Exception):
                    await self._leader_conn.close()
                self._leader_conn = None
            return False

    async def _release_leadership(self) -> None:
        if self._leader_conn is not None and self._leader_elector is not None:
            with contextlib.suppress(Exception):
                await self._leader_conn.execute(
                    text("SELECT pg_advisory_unlock(:id)"), {"id": self._leader_elector.lock_id}
                )
            with contextlib.suppress(Exception):
                await self._leader_conn.close()
            self._leader_conn = None
            self._leader_elector._is_leader = False
            self._leader_elector._acquired_at = None

    async def _loop(self) -> None:
        with contextlib.suppress(Exception):
            await self.sync_lists_from_db()

        while not self._stop_event.is_set():
            try:
                is_leader = await self._ensure_leadership()
                if not is_leader:
                    # Standby replica: drop queued evaluations so leader produces single alert
                    while not self._queue.empty():
                        self._queue.get_nowait()
                        self._queue.task_done()
                    await asyncio.sleep(0.25)
                    continue
                ev = await asyncio.wait_for(self._queue.get(), timeout=0.25)
                try:
                    await self.process_one(ev)
                finally:
                    self._queue.task_done()
            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.metrics.errors += 1
                logger.exception("Detection worker error: %s", exc)

        if self._leader_elector is None or self._leader_elector._is_leader:
            await self.drain_once(max_items=1000)
        await self._release_leadership()

    def start(self) -> None:
        """Start the background detection worker task."""
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        """Stop the background detection worker gracefully."""
        self._stop_event.set()
        if self._task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
