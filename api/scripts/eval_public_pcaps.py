# SPDX-License-Identifier: Apache-2.0
"""Evaluate detectors against operator-supplied public benign & malware DNS PCAPs.

Never downloads malware samples automatically and never commits raw PCAPs.
If no PCAP directories are supplied, honestly prints 'not measured' and exits 0.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inventory_pcaps(directory: Path | None) -> list[dict[str, Any]]:
    if directory is None or not directory.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(directory.glob("*.pcap*")):
        out.append({"file": p.name, "bytes": p.stat().st_size, "sha256": _sha256_file(p)})
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate detectors on local public DNS PCAPs")
    parser.add_argument("--benign-dir", default=None, help="Directory with benign DNS PCAPs")
    parser.add_argument(
        "--malware-dir",
        default=None,
        help="Directory with malware DNS PCAPs (untrusted data; offline parse only)",
    )
    args = parser.parse_args(argv)

    benign = inventory_pcaps(Path(args.benign_dir) if args.benign_dir else None)
    malware = inventory_pcaps(Path(args.malware_dir) if args.malware_dir else None)

    if not benign and not malware:
        print(
            json.dumps(
                {
                    "status": "not measured",
                    "reason": "No local benign or malware DNS PCAP directories supplied.",
                    "benign_pcaps": [],
                    "malware_pcaps": [],
                },
                indent=2,
            )
        )
        return 0

    print(
        json.dumps(
            {
                "status": "inventory_ready",
                "note": (
                    "Replay inventoried PCAPs through dns-sensor replay --pcap <file> into an "
                    "isolated instance, then run `dnsdash validate report` and `tune`."
                ),
                "benign_pcaps": benign,
                "malware_pcaps": malware,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
