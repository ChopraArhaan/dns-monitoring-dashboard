"""eTLD+1 (registered domain) resolution using a pinned Public Suffix List."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

PSL_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"


@lru_cache
def _load_suffixes(path: str = str(PSL_PATH)) -> frozenset[str]:
    suffixes: set[str] = set()
    psl_file = Path(path)
    if not psl_file.exists():
        return frozenset()
    for raw in psl_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("//"):
            continue
        suffixes.add(line)
    return frozenset(suffixes)


def registered_domain(domain: str) -> str:
    """Return eTLD+1 for a normalized domain name using the bundled PSL."""
    clean = domain.strip().strip(".").lower()
    if not clean:
        return ""
    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)

    suffixes = _load_suffixes()
    # Find longest matching suffix rule
    for idx in range(1, len(labels)):
        candidate_suffix = ".".join(labels[idx:])
        if candidate_suffix in suffixes:
            return ".".join(labels[idx - 1 :])

    # Fallback: last 2 labels
    return ".".join(labels[-2:])
