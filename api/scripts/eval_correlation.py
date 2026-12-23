"""Evaluate attack-chain correlation on synthetic multi-stage attacks + decoy noise.

Usage:
    python api/scripts/eval_correlation.py
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

API_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(API_DIR))

from app.investigation.correlator import correlate_alerts_in_memory  # noqa: E402
from app.models.alert import Alert  # noqa: E402


def main() -> None:
    base = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
    alerts = [
        # Multi-stage chain on host 10.0.0.10 (3 alerts -> should merge into 1 escalated incident)
        Alert(
            id=1,
            detector="typosquat_homograph",
            detector_id="typosquat_homograph",
            severity=65,
            title="Typosquat",
            client_ip="10.0.0.10",
            domain="paypa1-login.invalid",
            first_seen=base,
            last_seen=base,
        ),
        Alert(
            id=2,
            detector="ml_dga",
            detector_id="ml_dga",
            severity=75,
            title="DGA",
            client_ip="10.0.0.10",
            domain="xk3j9a8s7d6f.invalid",
            first_seen=base + timedelta(minutes=2),
            last_seen=base + timedelta(minutes=2),
        ),
        Alert(
            id=3,
            detector="c2_beaconing",
            detector_id="c2_beaconing",
            severity=35,  # Timing-only capped low; should escalate when corroborated
            title="Beaconing",
            client_ip="10.0.0.10",
            domain="c2.paypa1-login.invalid",
            first_seen=base + timedelta(minutes=5),
            last_seen=base + timedelta(minutes=10),
        ),
        # Decoy alerts on unrelated hosts sharing popular hub google.com (must NOT merge)
        Alert(
            id=4,
            detector="suspicious_tld",
            detector_id="suspicious_tld",
            severity=45,
            title="Decoy 1",
            client_ip="10.0.0.50",
            domain="google.com",
            first_seen=base + timedelta(minutes=1),
            last_seen=base + timedelta(minutes=1),
        ),
        Alert(
            id=5,
            detector="suspicious_tld",
            detector_id="suspicious_tld",
            severity=45,
            title="Decoy 2",
            client_ip="10.0.0.51",
            domain="google.com",
            first_seen=base + timedelta(minutes=3),
            last_seen=base + timedelta(minutes=3),
        ),
    ]
    incidents = correlate_alerts_in_memory(alerts)
    chain = [i for i in incidents if set(i["finding_ids"]) == {1, 2, 3}]
    false_merges = [i for i in incidents if 4 in i["finding_ids"] or 5 in i["finding_ids"]]

    print(f"Total alerts: {len(alerts)} -> Incidents: {len(incidents)}")
    print(f"Correct multi-stage grouping: {len(chain) == 1}")
    print(f"False merges with hub decoy:  {len(false_merges)}")
    if chain:
        print(f"Escalated beaconing severity: {chain[0]['severity']}")
        print(f"MITRE techniques:             {chain[0]['mitre_techniques']}")


if __name__ == "__main__":
    main()
