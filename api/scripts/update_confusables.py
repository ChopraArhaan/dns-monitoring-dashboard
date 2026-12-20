"""Fetch official Unicode UTS #39 confusables.txt for homograph detection.

License: Unicode License v3 (https://www.unicode.org/license.txt)
Usage:
    python api/scripts/update_confusables.py
"""

from __future__ import annotations

from pathlib import Path
from urllib.request import urlopen

CONFUSABLES_URL = "https://www.unicode.org/Public/security/latest/confusables.txt"
TARGET = Path(__file__).resolve().parents[1] / "app" / "detection" / "data" / "confusables.txt"


def main() -> None:
    with urlopen(CONFUSABLES_URL, timeout=30) as resp:  # noqa: S310
        content = resp.read().decode("utf-8")
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(content, encoding="utf-8")
    print(f"Updated {TARGET} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
