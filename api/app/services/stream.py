"""In-memory SSE event broadcaster with bounded per-client buffers and Last-Event-ID resume."""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
from typing import Any


@dataclass
class StreamFilter:
    """Server-side filter criteria for an SSE subscriber."""

    client_ip: str | None = None
    domain: str | None = None
    qtype: str | None = None
    rcode: str | None = None

    def matches(self, event: dict[str, Any]) -> bool:
        """Return True if event matches all configured filter criteria."""
        if self.client_ip and event.get("client_ip") != self.client_ip:
            return False
        if self.domain:
            qname = str(event.get("qname_norm") or event.get("qname") or "").lower()
            if self.domain.lower() not in qname:
                return False
        if self.qtype and str(event.get("qtype", "")).upper() != self.qtype.upper():
            return False
        if self.rcode and str(event.get("rcode", "")).upper() != self.rcode.upper():
            return False
        return True


@dataclass(eq=False)
class Subscriber:
    """Represents a connected SSE client with a bounded queue."""

    queue: asyncio.Queue[dict[str, Any]]
    filters: StreamFilter
    dropped: int = 0


class StreamBroadcaster:
    """Fans out ingested DNS events to SSE subscribers with ring-buffer resume."""

    def __init__(self, *, history_size: int = 1000, client_queue_maxsize: int = 256) -> None:
        self._history: deque[tuple[int, dict[str, Any]]] = deque(maxlen=max(1, history_size))
        self._client_queue_maxsize = max(1, client_queue_maxsize)
        self._subscribers: set[Subscriber] = set()
        self._seq = 0

    @property
    def subscriber_count(self) -> int:
        """Number of active SSE subscribers."""
        return len(self._subscribers)

    def publish(self, events: list[dict[str, Any]], event_type: str = "dns_event") -> None:
        """Assign monotonic SSE IDs, store in history, and push to matching subscribers."""
        for ev in events:
            self._seq += 1
            serializable = {
                "sse_id": self._seq,
                "_sse_type": event_type,
                **{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in ev.items()},
            }
            if event_type == "dns_event":
                self._history.append((self._seq, serializable))

            for sub in list(self._subscribers):
                if event_type == "dns_event" and not sub.filters.matches(serializable):
                    continue
                if sub.queue.full():
                    sub.dropped += 1
                    continue
                sub.queue.put_nowait(serializable)

    def publish_alerts(self, alerts: list[dict[str, Any]]) -> None:
        """Broadcast new/updated alerts to connected SSE subscribers."""
        self.publish(alerts, event_type="alert")

    def subscribe(
        self,
        *,
        filters: StreamFilter | None = None,
        last_event_id: int | None = None,
    ) -> Subscriber:
        """Register a subscriber and replay missed events newer than last_event_id."""
        sub = Subscriber(
            queue=asyncio.Queue(maxsize=self._client_queue_maxsize),
            filters=filters or StreamFilter(),
        )
        if last_event_id is not None:
            for seq, ev in self._history:
                if seq > last_event_id and sub.filters.matches(ev):
                    if sub.queue.full():
                        sub.dropped += 1
                    else:
                        sub.queue.put_nowait(ev)
        self._subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        """Remove a subscriber on disconnect."""
        self._subscribers.discard(sub)
