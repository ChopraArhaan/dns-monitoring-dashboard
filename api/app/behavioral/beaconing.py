"""Jitter-tolerant C2 beaconing detector with interval statistics & benign allowlist."""

from __future__ import annotations

import math
from collections import OrderedDict, deque
from datetime import UTC, datetime
from statistics import median
from typing import Any

from app.detection.base import BoundedDetectionState, Detector, DetectorMetadata, Finding
from app.detection.psl import registered_domain

DEFAULT_BENIGN_PERIODIC = frozenset(
    {
        "pool.ntp.org",
        "time.windows.com",
        "time.apple.com",
        "time.google.com",
        "connectivitycheck.gstatic.com",
        "msftconnecttest.com",
        "captive.apple.com",
        "windowsupdate.com",
        "telemetry.microsoft.com",
    }
)


def coefficient_of_variation(values: list[float]) -> float:
    """Compute sample CV (stddev / mean); returns 1.0 when undefined or non-positive mean."""
    clean = [v for v in values if v >= 0.0 and math.isfinite(v)]
    if len(clean) < 2:
        return 1.0
    mean_val = sum(clean) / len(clean)
    if mean_val <= 1e-9:
        return 0.0
    var = sum((x - mean_val) ** 2 for x in clean) / len(clean)
    return math.sqrt(var) / mean_val


def median_abs_deviation(values: list[float]) -> float:
    """Compute median absolute deviation (MAD)."""
    clean = [v for v in values if math.isfinite(v)]
    if not clean:
        return 0.0
    med = median(clean)
    return float(median([abs(x - med) for x in clean]))


def bowley_skewness(values: list[float]) -> float:
    """Compute Bowley quartile skewness in [-1, 1]; returns 0.0 when IQR == 0."""
    clean = sorted(v for v in values if math.isfinite(v))
    n = len(clean)
    if n < 4:
        return 0.0
    q1 = clean[n // 4]
    q2 = clean[n // 2]
    q3 = clean[(3 * n) // 4]
    iqr = q3 - q1
    if iqr <= 1e-9:
        return 0.0
    return (q3 + q1 - 2.0 * q2) / iqr


def interval_histogram(intervals: list[float], bins: int = 8) -> list[dict[str, float | int]]:
    """Build compact histogram buckets of inter-arrival times for alert visualization."""
    if not intervals:
        return []
    lo, hi = min(intervals), max(intervals)
    if hi - lo <= 1e-6:
        return [{"bin_start": round(lo, 2), "bin_end": round(hi, 2), "count": len(intervals)}]
    width = (hi - lo) / bins
    counts = [0] * bins
    for val in intervals:
        idx = min(bins - 1, max(0, int((val - lo) / width)))
        counts[idx] += 1
    return [
        {
            "bin_start": round(lo + i * width, 2),
            "bin_end": round(lo + (i + 1) * width, 2),
            "count": counts[i],
        }
        for i in range(bins)
    ]


def _event_epoch(event: dict[str, Any]) -> float:
    ts = event.get("timestamp")
    if isinstance(ts, datetime):
        return ts.timestamp()
    if isinstance(ts, str):
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return datetime.now(UTC).timestamp()


class BeaconingDetector(Detector):
    """Detects periodic C2 beaconing tolerant of up to ~50% jitter."""

    metadata = DetectorMetadata(
        id="c2_beaconing",
        name="C2 Beaconing Detector",
        description=(
            "Analyzes per-(device, eTLD+1) inter-arrival time regularity (CV, MAD, Bowley "
            "skewness) and response-size consistency, excluding benign periodic services."
        ),
        mitre_technique="T1071.004",
    )
    config_schema = {
        "min_queries": "int",
        "min_duration_seconds": "float",
        "max_cv": "float",
        "window_seconds": "int",
        "severity": "int",
    }

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        benign_allowlist: set[str] | None = None,
    ) -> None:
        super().__init__(config)
        self.benign_allowlist = set(DEFAULT_BENIGN_PERIODIC)
        if benign_allowlist:
            self.benign_allowlist.update(d.strip(".").lower() for d in benign_allowlist)
        self._series: OrderedDict[str, deque[tuple[float, str, int]]] = OrderedDict()
        self._max_keys = 5000

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
        if not domain or domain.endswith((".local", ".arpa")):
            return []
        reg = registered_domain(domain)
        if not reg or domain in self.benign_allowlist or reg in self.benign_allowlist:
            return []

        client_ip = str(event.get("client_ip") or "")
        event_id = str(event.get("event_id") or "")
        pkt_size = int(event.get("packet_size") or 0)
        ts = _event_epoch(event)

        window_s = int(self.config.get("window_seconds", 3600))
        min_queries = int(self.config.get("min_queries", 6))
        min_duration = float(self.config.get("min_duration_seconds", 15.0))
        max_cv = float(self.config.get("max_cv", 0.35))
        # Timing-only beaconing alerts are capped at low severity (<= 39) until
        # corroborated by independent signals in the attack-chain correlator.
        severity = min(39, int(self.config.get("severity", 35)))

        key = f"{client_ip}:{reg}"
        dq = self._series.get(key)
        if dq is None:
            if len(self._series) >= self._max_keys:
                self._series.popitem(last=False)
            dq = deque()
            self._series[key] = dq
        else:
            self._series.move_to_end(key)

        dq.append((ts, event_id, pkt_size))
        cutoff = ts - window_s
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        if len(dq) < min_queries:
            return []

        duration = dq[-1][0] - dq[0][0]
        if duration < min_duration:
            return []

        intervals = [dq[i][0] - dq[i - 1][0] for i in range(1, len(dq)) if dq[i][0] > dq[i - 1][0]]
        if len(intervals) < min_queries - 1:
            return []

        cv = coefficient_of_variation(intervals)
        mad = median_abs_deviation(intervals)
        skew = bowley_skewness(intervals)
        mean_iv = sum(intervals) / len(intervals)

        if cv > max_cv:
            return []

        sizes = [float(item[2]) for item in dq if item[2] > 0]
        size_cv = coefficient_of_variation(sizes) if len(sizes) >= 2 else 0.0
        confidence = round(max(0.5, min(0.96, 1.0 - (cv / max(0.01, max_cv * 1.6)))), 2)
        evidence = [item[1] for item in dq if item[1]][-25:]

        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=confidence,
                title=f"Periodic beaconing to {reg} from {client_ip} (~{mean_iv:.1f}s interval)",
                reasons=[
                    f"Observed {len(dq)} queries over {duration:.1f}s with mean interval "
                    f"{mean_iv:.2f}s (CV={cv:.3f} <= {max_cv}, MAD={mad:.2f}s, skew={skew:.2f})"
                ],
                features={
                    "registered_domain": reg,
                    "query_count": len(dq),
                    "duration_seconds": round(duration, 2),
                    "mean_interval_s": round(mean_iv, 3),
                    "interval_cv": round(cv, 4),
                    "interval_mad_s": round(mad, 3),
                    "bowley_skewness": round(skew, 3),
                    "size_cv": round(size_cv, 3),
                    "interval_histogram": interval_histogram(intervals),
                },
                evidence_event_ids=evidence,
                client_ip=client_ip,
                domain=reg,
                window_seconds=window_s,
                mitre_technique=self.metadata.mitre_technique,
                dedup_key=f"{self.metadata.id}:{client_ip}:{reg}",
            )
        ]
