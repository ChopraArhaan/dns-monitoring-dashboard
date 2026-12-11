"""Batched, gzip-compressed NDJSON ingestor with retry, backpressure, and disk spooling."""

from __future__ import annotations

import gzip
import logging
import tempfile
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

import httpx

from dns_sensor.models import DnsEventPayload

logger = logging.getLogger("dns_sensor.ingestor")


@dataclass
class IngestorMetrics:
    """Operational counters for the sensor ingestion client."""

    queued: int = 0
    dropped: int = 0
    sent: int = 0
    retried: int = 0
    spooled: int = 0
    spool_replayed: int = 0


class BatchIngestor:
    """Buffers DNS events, ships gzipped NDJSON batches, and spools to disk on API outage."""

    def __init__(
        self,
        *,
        api_url: str,
        api_key: str,
        batch_size: int = 100,
        max_queue_size: int = 10_000,
        spool_dir: Path | None = None,
        max_retries: int = 3,
        base_backoff_s: float = 0.25,
        timeout_s: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._endpoint = f"{api_url.rstrip('/')}/api/v1/ingest/events"
        self._api_key = api_key
        self._batch_size = max(1, batch_size)
        self._max_queue_size = max(1, max_queue_size)
        self._spool_dir = spool_dir or (Path(tempfile.gettempdir()) / "dns_sensor_spool")
        self._max_retries = max(0, max_retries)
        self._base_backoff_s = base_backoff_s
        self._queue: deque[DnsEventPayload] = deque()
        self._client = httpx.Client(timeout=timeout_s, transport=transport)
        self.metrics = IngestorMetrics()

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._client.close()

    def enqueue(self, event: DnsEventPayload) -> bool:
        """Add an event to the bounded queue; returns False if dropped due to backpressure."""
        if len(self._queue) >= self._max_queue_size:
            self.metrics.dropped += 1
            return False
        self._queue.append(event)
        self.metrics.queued += 1
        return True

    def enqueue_many(self, events: list[DnsEventPayload]) -> int:
        """Enqueue multiple events and return how many were accepted."""
        accepted = 0
        for ev in events:
            if self.enqueue(ev):
                accepted += 1
        return accepted

    def _encode_ndjson_gzip(self, batch: list[DnsEventPayload]) -> bytes:
        ndjson = "\n".join(ev.model_dump_json() for ev in batch) + "\n"
        return gzip.compress(ndjson.encode("utf-8"))

    def _post_compressed(self, payload: bytes) -> bool:
        headers = {
            "Content-Type": "application/x-ndjson",
            "Content-Encoding": "gzip",
            "X-API-Key": self._api_key,
        }
        for attempt in range(self._max_retries + 1):
            try:
                resp = self._client.post(self._endpoint, content=payload, headers=headers)
                if resp.status_code in (200, 202):
                    return True
                logger.warning("Ingest API returned HTTP %s", resp.status_code)
            except httpx.HTTPError as exc:
                logger.warning("Ingest HTTP error (attempt %d): %s", attempt + 1, exc)

            if attempt < self._max_retries:
                self.metrics.retried += 1
                time.sleep(self._base_backoff_s * (2**attempt))
        return False

    def _spool_to_disk(self, payload: bytes, count: int) -> Path:
        self._spool_dir.mkdir(parents=True, exist_ok=True)
        fname = f"spool_{int(time.time() * 1_000_000)}_{count}.ndjson.gz"
        path = self._spool_dir / fname
        path.write_bytes(payload)
        self.metrics.spooled += count
        return path

    def drain_spool(self) -> int:
        """Attempt to replay any spooled batches from disk. Returns number of files replayed."""
        if not self._spool_dir.exists():
            return 0
        replayed = 0
        for spool_file in sorted(self._spool_dir.glob("spool_*.ndjson.gz")):
            payload = spool_file.read_bytes()
            if self._post_compressed(payload):
                spool_file.unlink(missing_ok=True)
                replayed += 1
                self.metrics.spool_replayed += 1
            else:
                break
        return replayed

    def flush(self) -> int:
        """Flush all queued events in batches; spool to disk if API is down."""
        self.drain_spool()
        sent_total = 0
        while self._queue:
            batch: list[DnsEventPayload] = []
            while self._queue and len(batch) < self._batch_size:
                batch.append(self._queue.popleft())
            payload = self._encode_ndjson_gzip(batch)
            if self._post_compressed(payload):
                self.metrics.sent += len(batch)
                sent_total += len(batch)
            else:
                self._spool_to_disk(payload, len(batch))
        return sent_total
