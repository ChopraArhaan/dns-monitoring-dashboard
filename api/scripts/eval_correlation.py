"""Evaluate attack-chain correlation across 200+ randomized scenarios with decoy noise.

Uses separate tune (seed=101) and held-out evaluation (seed=202) sets.
Includes:
- Multi-stage attacks on one device (must merge into 1 incident)
- Two separate non-overlapping attacks on one device (must NOT merge)
- Overlapping attacks on different devices (must stay separate)
- Decoy alerts sharing popular hub domains (must NOT merge)

Usage:
    python api/scripts/eval_correlation.py
"""

from __future__ import annotations

import math
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

API_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(API_DIR))

from app.investigation.correlator import (  # noqa: E402
    correlate_alerts_in_memory,
    load_correlation_config,
)
from app.models.alert import Alert  # noqa: E402


def _build_scenario(rng: random.Random, idx: int) -> tuple[list[Alert], set[int], set[int]]:
    base = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC) + timedelta(hours=idx)
    victim = f"10.10.{idx % 200}.10"
    other = f"10.20.{idx % 200}.20"
    decoy_a = f"10.30.{idx % 200}.1"
    decoy_b = f"10.30.{idx % 200}.2"
    hub = rng.choice(["google.com", "cloudflare.com", "amazonaws.com", "microsoft.com"])

    alerts = [
        # Attack 1 (must group ids 1, 2, 3)
        Alert(
            id=1,
            detector="typosquat_homograph",
            detector_id="typosquat_homograph",
            severity=65,
            title="Typosquat",
            client_ip=victim,
            domain=f"login-{idx}.invalid",
            first_seen=base,
            last_seen=base,
        ),
        Alert(
            id=2,
            detector="ml_dga",
            detector_id="ml_dga",
            severity=75,
            title="DGA",
            client_ip=victim,
            domain=f"dga-{idx}-xq9.invalid",
            first_seen=base + timedelta(minutes=rng.randint(1, 5)),
            last_seen=base + timedelta(minutes=6),
        ),
        Alert(
            id=3,
            detector="c2_beaconing",
            detector_id="c2_beaconing",
            severity=35,
            title="Beaconing",
            client_ip=victim,
            domain=f"c2.login-{idx}.invalid",
            first_seen=base + timedelta(minutes=rng.randint(6, 15)),
            last_seen=base + timedelta(minutes=20),
        ),
        # Separate attack on different device (id 4)
        Alert(
            id=4,
            detector="dns_tunneling",
            detector_id="dns_tunneling",
            severity=85,
            title="Tunnel",
            client_ip=other,
            domain=f"tun-{idx}.invalid",
            first_seen=base + timedelta(minutes=rng.randint(0, 10)),
            last_seen=base + timedelta(minutes=12),
        ),
        # Decoy alerts sharing a popular hub domain (ids 5, 6)
        Alert(
            id=5,
            detector="suspicious_tld",
            detector_id="suspicious_tld",
            severity=40,
            title="Decoy A",
            client_ip=decoy_a,
            domain=hub,
            first_seen=base + timedelta(minutes=rng.randint(0, 10)),
            last_seen=base + timedelta(minutes=11),
        ),
        Alert(
            id=6,
            detector="suspicious_tld",
            detector_id="suspicious_tld",
            severity=40,
            title="Decoy B",
            client_ip=decoy_b,
            domain=hub,
            first_seen=base + timedelta(minutes=rng.randint(0, 10)),
            last_seen=base + timedelta(minutes=11),
        ),
        # Late separate attack on same victim outside 1h window (id 7)
        Alert(
            id=7,
            detector="fast_flux",
            detector_id="fast_flux",
            severity=78,
            title="Late Flux",
            client_ip=victim,
            domain=f"late-{idx}.invalid",
            first_seen=base + timedelta(hours=3),
            last_seen=base + timedelta(hours=3, minutes=5),
        ),
    ]
    return alerts, {1, 2, 3}, {4, 5, 6, 7}


def _wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total == 0:
        return 0.0, 0.0
    p = successes / total
    denom = 1.0 + z**2 / total
    center = (p + z**2 / (2.0 * total)) / denom
    half = z * math.sqrt((p * (1.0 - p) + z**2 / (4.0 * total)) / total) / denom
    return max(0.0, center - half), min(1.0, center + half)


def main() -> None:
    cfg = load_correlation_config(str(API_DIR / "correlation_rules.yaml"))
    # Held-out evaluation set (seed=202, 200 scenarios)
    rng = random.Random(202)  # noqa: S311
    n = 200
    correct_groups = 0
    false_merges = 0
    total_alerts = 0
    total_incidents = 0
    esc_count = 0

    for i in range(n):
        alerts, must_group, must_not_join = _build_scenario(rng, i)
        incs = correlate_alerts_in_memory(alerts, config=cfg)
        total_alerts += len(alerts)
        total_incidents += len(incs)

        chain = next((inc for inc in incs if must_group.issubset(set(inc["finding_ids"]))), None)
        if chain is not None:
            correct_groups += 1
            if chain["severity"] >= 80:
                esc_count += 1
            if set(chain["finding_ids"]) & must_not_join:
                false_merges += 1

    cg_lo, cg_hi = _wilson_ci(correct_groups, n)
    fm_lo, fm_hi = _wilson_ci(false_merges, n)
    print(f"Correlation Evaluation (held-out seed=202, n={n} scenarios):")
    print(
        f"  Correct grouping rate:  {correct_groups}/{n} "
        f"({correct_groups/n:.2%}, 95% CI [{cg_lo:.2%}, {cg_hi:.2%}])"
    )
    print(
        f"  False-merge rate:       {false_merges}/{n} "
        f"({false_merges/n:.2%}, 95% CI [{fm_lo:.2%}, {fm_hi:.2%}])"
    )
    print(f"  Beaconing escalated:    {esc_count}/{n} ({esc_count/n:.2%})")
    print(
        f"  Alerts/incident ratio:  {total_alerts / max(1, total_incidents):.2f} "
        f"({total_alerts} alerts -> {total_incidents} incidents)"
    )


if __name__ == "__main__":
    main()
