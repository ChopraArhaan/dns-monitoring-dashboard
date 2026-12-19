"""Fetch a dated sample of benign domains from the Tranco Top Sites list.

Tranco (https://tranco-list.eu/) is published for research use.
Usage:
    python api/scripts/fetch_tranco_heldout.py --count 200 --output tranco_sample.json
"""

from __future__ import annotations

import argparse
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import urlopen

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch a dated Tranco benign domain sample")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--output", type=Path, default=Path("tranco_sample.json"))
    args = parser.parse_args()

    with urlopen(TRANCO_URL, timeout=30) as resp:  # noqa: S310
        raw_zip = resp.read()

    domains: list[str] = []
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as f:
            for line in f:
                parts = line.decode("utf-8", errors="ignore").strip().split(",")
                if len(parts) == 2 and parts[1]:
                    domains.append(parts[1].lower())
                if len(domains) >= args.count:
                    break

    payload = {
        "source": TRANCO_URL,
        "download_date": datetime.now(UTC).isoformat(),
        "license": "Tranco research dataset (https://tranco-list.eu/)",
        "count": len(domains),
        "domains": domains,
    }
    args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {len(domains)} Tranco domains to {args.output}")


if __name__ == "__main__":
    main()
