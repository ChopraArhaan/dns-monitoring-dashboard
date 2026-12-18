"""Detector base interface, Finding schema, and bounded sliding-window state."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class DetectorMetadata:
    """Static metadata describing a detector."""

    id: str
    name: str
    description: str
    mitre_technique: str | None = None


@dataclass
class Finding:
    """Explainable detection output produced by a Detector."""

    detector_id: str
    severity: int
    confidence: float
    title: str
    reasons: list[str]
    features: dict[str, Any]
    evidence_event_ids: list[str]
    client_ip: str | None = None
    domain: str | None = None
    window_seconds: int = 60
    mitre_technique: str | None = None
    dedup_key: str = ""

    def __post_init__(self) -> None:
        self.severity = max(0, min(100, int(self.severity)))
        self.confidence = max(0.0, min(1.0, float(self.confidence)))
        if not self.dedup_key:
            self.dedup_key = f"{self.detector_id}:{self.client_ip or '-'}:{self.domain or '-'}"


class BoundedDetectionState:
    """LRU + TTL-bounded per-key sliding-window state for stateful detectors."""

    def __init__(self, *, max_keys: int = 10_000, ttl_seconds: int = 3600) -> None:
        self._max_keys = max(100, max_keys)
        self._ttl_seconds = max(60, ttl_seconds)
        self._windows: OrderedDict[str, deque[tuple[float, str]]] = OrderedDict()
        self._baselines: OrderedDict[str, float] = OrderedDict()

    @property
    def key_count(self) -> int:
        """Current number of tracked state keys."""
        return len(self._windows)

    def record(self, key: str, ts_epoch: float, event_id: str, window_seconds: int) -> list[str]:
        """Record an event timestamp + ID under `key` and return active event IDs in window."""
        dq = self._windows.get(key)
        if dq is None:
            if len(self._windows) >= self._max_keys:
                self._windows.popitem(last=False)
            dq = deque()
            self._windows[key] = dq
        else:
            self._windows.move_to_end(key)

        dq.append((ts_epoch, event_id))
        cutoff = ts_epoch - window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        return [eid for _, eid in dq]

    def update_baseline(self, key: str, observed_rate: float, alpha: float = 0.2) -> float:
        """Update and return an EWMA baseline rate for `key`."""
        prev = self._baselines.get(key)
        if prev is None:
            if len(self._baselines) >= self._max_keys:
                self._baselines.popitem(last=False)
            self._baselines[key] = observed_rate
            return observed_rate
        self._baselines.move_to_end(key)
        updated = (alpha * observed_rate) + ((1.0 - alpha) * prev)
        self._baselines[key] = updated
        return prev  # Return prior baseline for spike comparison

    def prune_stale(self, now_epoch: float) -> int:
        """Evict keys whose newest entry is older than ttl_seconds."""
        cutoff = now_epoch - self._ttl_seconds
        stale_keys = [k for k, dq in self._windows.items() if not dq or dq[-1][0] < cutoff]
        for k in stale_keys:
            self._windows.pop(k, None)
        return len(stale_keys)


class Detector(ABC):
    """Abstract base class for all DNS threat detectors."""

    metadata: DetectorMetadata
    config_schema: dict[str, Any] = {}

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config: dict[str, Any] = dict(config or {})
        self.enabled: bool = bool(self.config.get("enabled", True))

    def configure(self, config: dict[str, Any]) -> None:
        """Update detector configuration dynamically."""
        self.config.update(config)
        if "enabled" in config:
            self.enabled = bool(config["enabled"])

    @abstractmethod
    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        """Analyze a single normalized DNS event and return zero or more Findings."""

    def on_window_close(self, window_end: datetime, state: BoundedDetectionState) -> list[Finding]:
        """Optional lifecycle hook called when a time window closes."""
        return []
