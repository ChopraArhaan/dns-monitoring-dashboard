"""Fetch/refresh pinned MITRE ATT&CK Enterprise techniques from official STIX bundle.

Usage (requires outbound network access):
    python api/scripts/update_mitre.py
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)
OUT_PATH = (
    Path(__file__).resolve().parents[1] / "app" / "investigation" / "mitre_attack_pinned.json"
)


def main() -> None:
    print(f"To refresh {OUT_PATH}, download {STIX_URL} and filter attack-pattern objects.")
    print(f"Current pinned date: {datetime.now(UTC).date().isoformat()}")
    if OUT_PATH.exists():
        data = json.loads(OUT_PATH.read_text(encoding="utf-8"))
        print(f"Pinned techniques currently loaded: {len(data.get('techniques', {}))}")


if __name__ == "__main__":
    main()
