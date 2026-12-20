"""Evaluate BeaconingDetector across 0-50% jitter vs. benign periodic & random traffic.

Usage:
    python api/scripts/eval_beaconing.py
"""

from __future__ import annotations

import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

API_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(API_DIR))

from app.behavioral.beaconing import BeaconingDetector  # noqa: E402
from app.detection.base import BoundedDetectionState  # noqa: E402


def _run_stream(
    intervals: list[float], domain: str, client_ip: str, det: BeaconingDetector
) -> bool:
    state = BoundedDetectionState()
    ts = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
    for i, iv in enumerate(intervals):
        ts = ts + timedelta(seconds=iv)
        hits = det.analyze(
            {
                "event_id": f"{client_ip}-{domain}-{i}",
                "timestamp": ts,
                "client_ip": client_ip,
                "qname_norm": domain,
                "packet_size": 90,
            },
            state,
        )
        if hits:
            return True
    return False


def main() -> None:
    rng = random.Random(42)  # noqa: S311
    base_iv = 10.0
    n_trials = 25

    print("Beaconing Evaluation (synthetic, 10s base interval, 10 queries):")
    for jitter_pct in (0, 10, 20, 30, 40, 50):
        det = BeaconingDetector({"min_queries": 6, "min_duration_seconds": 15.0, "max_cv": 0.35})
        detected = 0
        for t in range(n_trials):
            j = jitter_pct / 100.0
            ivs = [base_iv * rng.uniform(1.0 - j, 1.0 + j) for _ in range(10)]
            if _run_stream(
                ivs, f"bcn-{jitter_pct}-{t}.example.invalid", f"10.0.{jitter_pct}.{t}", det
            ):
                detected += 1
        print(
            f"  Jitter {jitter_pct:2d}% -> recall = {detected}/{n_trials} ({detected/n_trials:.2%})"
        )

    # Benign periodic (allowlisted) & random Poisson-like traffic
    det_b = BeaconingDetector({"min_queries": 6, "min_duration_seconds": 15.0, "max_cv": 0.35})
    benign_fp = 0
    for t in range(n_trials):
        if _run_stream([10.0] * 10, "pool.ntp.org", f"10.1.0.{t}", det_b):
            benign_fp += 1
    rand_fp = 0
    for t in range(n_trials):
        ivs = [rng.expovariate(1.0 / 10.0) for _ in range(10)]
        if _run_stream(ivs, f"rand-{t}.example.com", f"10.2.0.{t}", det_b):
            rand_fp += 1
    print(f"  Benign periodic (NTP) FP = {benign_fp}/{n_trials} ({benign_fp/n_trials:.2%})")
    print(f"  Random exponential FP    = {rand_fp}/{n_trials} ({rand_fp/n_trials:.2%})")


if __name__ == "__main__":
    main()
