"""Evaluate BeaconingDetector across 0-50% jitter vs. benign periodic & random traffic.

Uses separate tuning (seed=101) and evaluation (seed=202) sets, 200 trials per
jitter level, realistic benign periodic patterns (OS update checks, polling apps,
browser keepalive, NTP variants), and reports minimum observation time to detect.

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
) -> float | None:
    """Return elapsed seconds to first detection, or None if not detected."""
    state = BoundedDetectionState()
    start = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
    ts = start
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
            return (ts - start).total_seconds()
    return None


def main() -> None:
    tune_rng = random.Random(101)  # noqa: S311
    eval_rng = random.Random(202)  # noqa: S311
    base_iv = 10.0
    n_trials = 200

    # Tune max_cv on separate tuning set (aim: >=90% recall at 30% jitter, low random FP)
    best_cv = 0.35
    best_score = -1.0
    for cand_cv in (0.25, 0.30, 0.35, 0.40):
        det_t = BeaconingDetector(
            {"min_queries": 6, "min_duration_seconds": 15.0, "max_cv": cand_cv}
        )
        tp = 0
        fp = 0
        for t in range(50):
            ivs_pos = [base_iv * tune_rng.uniform(0.7, 1.3) for _ in range(10)]
            if _run_stream(ivs_pos, f"tune-{t}.invalid", f"10.9.0.{t}", det_t) is not None:
                tp += 1
            ivs_neg = [tune_rng.expovariate(1.0 / base_iv) for _ in range(10)]
            if _run_stream(ivs_neg, f"tneg-{t}.example.com", f"10.9.1.{t}", det_t) is not None:
                fp += 1
        score = (tp / 50.0) - (fp / 50.0)
        if score > best_score:
            best_score = score
            best_cv = cand_cv

    print(f"Tuned max_cv on seed=101 -> {best_cv} (score={best_score:.3f})")
    print(
        f"Beaconing Evaluation (held-out seed=202, {n_trials} trials/level, 10s base, 12 queries):"
    )
    for jitter_pct in (0, 10, 20, 30, 40, 50):
        det = BeaconingDetector({"min_queries": 6, "min_duration_seconds": 15.0, "max_cv": best_cv})
        detected = 0
        obs_times: list[float] = []
        for t in range(n_trials):
            j = jitter_pct / 100.0
            ivs = [base_iv * eval_rng.uniform(1.0 - j, 1.0 + j) for _ in range(12)]
            elapsed = _run_stream(
                ivs, f"bcn-{jitter_pct}-{t}.example.invalid", f"10.0.{jitter_pct}.{t}", det
            )
            if elapsed is not None:
                detected += 1
                obs_times.append(elapsed)
        min_obs = f"{min(obs_times):.1f}s" if obs_times else "n/a"
        print(
            f"  Jitter {jitter_pct:2d}% -> recall = {detected:3d}/{n_trials} "
            f"({detected/n_trials:.2%}), min_obs={min_obs}"
        )

    # Realistic benign periodic traffic
    benign_cases = {
        "NTP (allowlisted)": ("pool.ntp.org", lambda: 10.0),
        "OS update (allowlisted)": (
            "windowsupdate.com",
            lambda: 10.0 * eval_rng.uniform(0.95, 1.05),
        ),
        "Browser keepalive (non-allowlisted)": (
            "keepalive-edge.example.com",
            lambda: 10.0 * eval_rng.uniform(0.2, 1.8),
        ),
        "Polling app (non-allowlisted)": (
            "sync-poll.example.com",
            lambda: 10.0 * eval_rng.uniform(0.9, 1.1),
        ),
        "Random exponential": (
            "rand-browse.example.com",
            lambda: eval_rng.expovariate(1.0 / base_iv),
        ),
    }
    print("Benign / negative traffic (200 trials each):")
    for label, (domain, iv_fn) in benign_cases.items():
        det_b = BeaconingDetector(
            {"min_queries": 6, "min_duration_seconds": 15.0, "max_cv": best_cv}
        )
        fps = 0
        for t in range(n_trials):
            ivs = [iv_fn() for _ in range(12)]
            dom = domain if "allowlisted" in label else f"{t}-{domain}"
            if _run_stream(ivs, dom, f"10.5.0.{t}", det_b) is not None:
                fps += 1
        print(f"  {label:38s} FP = {fps:3d}/{n_trials} ({fps/n_trials:.2%})")


if __name__ == "__main__":
    main()
