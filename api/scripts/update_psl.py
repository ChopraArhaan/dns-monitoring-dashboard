"""Update the bundled Public Suffix List from publicsuffix.org.

Usage:
    python api/scripts/update_psl.py
"""

from __future__ import annotations

from pathlib import Path
from urllib.request import urlopen

PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
TARGET = (
    Path(__file__).resolve().parents[1] / "app" / "detection" / "data" / "public_suffix_list.dat"
)


def main() -> None:
    with urlopen(PSL_URL, timeout=30) as resp:  # noqa: S310
        content = resp.read().decode("utf-8")
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(content, encoding="utf-8")
    print(f"Updated {TARGET} ({len(content)} bytes)")


if __name__ == "__main__":
    main()
