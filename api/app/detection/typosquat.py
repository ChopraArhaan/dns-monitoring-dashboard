"""Typosquatting and IDN/punycode homograph detector against protected brands.

Supports:
- Damerau-Levenshtein distance (handles adjacent transpositions)
- Keyboard-adjacency substitution awareness
- TLD swap (e.g. paypal.net vs paypal.com)
- Combosquatting (e.g. paypal-login.com)
- Mixed-script detection (Latin mixed with Cyrillic/Greek)
- Punycode decoding & confusable skeleton (optional UTS #39 confusables.txt loader)
"""

from __future__ import annotations

import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.detection.base import BoundedDetectionState, Detector, DetectorMetadata, Finding
from app.detection.psl import registered_domain

CONFUSABLES_PATH = Path(__file__).resolve().parent / "data" / "confusables.txt"

BASE_CONFUSABLE_MAP: dict[int, str] = {
    ord("а"): "a",
    ord("е"): "e",
    ord("о"): "o",
    ord("р"): "p",
    ord("с"): "c",
    ord("у"): "y",
    ord("х"): "x",
    ord("і"): "i",
    ord("ѕ"): "s",
    ord("α"): "a",
    ord("ε"): "e",
    ord("ο"): "o",
    ord("ρ"): "p",
    ord("0"): "o",
    ord("1"): "l",
    ord("3"): "e",
    ord("5"): "s",
}

KEYBOARD_NEIGHBORS: dict[str, str] = {
    "a": "qwsz",
    "e": "wrsd",
    "i": "uokj",
    "o": "ipkl",
    "p": "ol",
    "l": "okp",
    "m": "njk",
    "n": "bmjh",
}

COMBO_KEYWORDS = ("login", "signin", "verify", "secure", "account", "support", "update", "auth")


@lru_cache
def _load_confusable_map() -> dict[int, str]:
    mapping = dict(BASE_CONFUSABLE_MAP)
    if CONFUSABLES_PATH.exists():
        for raw in CONFUSABLES_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = [p.strip() for p in line.split(";")]
            if len(parts) < 2:
                continue
            try:
                src_cp = int(parts[0], 16)
                tgt = "".join(chr(int(cp, 16)) for cp in parts[1].split())
                if tgt.isascii():
                    mapping[src_cp] = tgt.lower()
            except ValueError:
                continue
    return mapping


def decode_idn(domain: str) -> str:
    """Safely decode punycode (xn--) domain labels to Unicode."""
    clean = domain.strip(".").lower()
    if "xn--" not in clean:
        return clean
    try:
        return clean.encode("ascii").decode("idna").lower()
    except UnicodeError:
        return clean


def to_skeleton(text: str) -> str:
    """Convert Unicode/digit lookalikes and common digraphs to an ASCII skeleton."""
    mapped = text.translate(_load_confusable_map())
    return mapped.replace("rn", "m").replace("vv", "w")


def has_mixed_scripts(label: str) -> bool:
    """Return True if a single label mixes Latin with Cyrillic or Greek characters."""
    scripts: set[str] = set()
    for ch in label:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        elif "LATIN" in name:
            scripts.add("LATIN")
    return "LATIN" in scripts and len(scripts) >= 2


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (Damerau-Levenshtein) distance."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if not la:
        return lb
    if not lb:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


levenshtein = damerau_levenshtein


def is_keyboard_typo(a: str, b: str) -> bool:
    """Return True if equal-length strings differ by exactly 1 adjacent-key substitution."""
    if len(a) != len(b):
        return False
    diffs = [(x, y) for x, y in zip(a, b, strict=True) if x != y]
    if len(diffs) != 1:
        return False
    x, y = diffs[0]
    return y in KEYBOARD_NEIGHBORS.get(x, "") or x in KEYBOARD_NEIGHBORS.get(y, "")


class TyposquatHomographDetector(Detector):
    """Flags lookalike typosquats, TLD swaps, combosquats, and IDN homographs."""

    metadata = DetectorMetadata(
        id="typosquat_homograph",
        name="Typosquatting & IDN Homograph Detector",
        description=(
            "Detects Damerau-Levenshtein typosquats, keyboard typos, TLD swaps, combosquatting, "
            "mixed-script labels, and punycode/UTS #39 homographs."
        ),
        mitre_technique="T1583.001",
    )
    config_schema = {"max_edit_distance": "int", "severity": "int"}

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        protected_brands: list[str] | None = None,
    ) -> None:
        super().__init__(config)
        self.protected_brands: list[str] = protected_brands if protected_brands is not None else []

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        if not self.protected_brands:
            return []

        raw_domain = str(event.get("qname_raw") or event.get("qname_norm") or "").strip(".").lower()
        norm_domain = str(event.get("qname_norm") or raw_domain).strip(".").lower()
        if not norm_domain:
            return []

        decoded = decode_idn(raw_domain or norm_domain)
        reg = registered_domain(decoded)
        sld = reg.split(".", 1)[0] if reg else ""
        if not sld:
            return []

        max_dist = int(self.config.get("max_edit_distance", 2))
        severity = int(self.config.get("severity", 82))
        is_punycode = "xn--" in raw_domain or any(ord(c) > 127 for c in decoded)
        mixed = has_mixed_scripts(sld)
        skel = to_skeleton(sld)

        for brand in self.protected_brands:
            brand_reg = registered_domain(brand)
            brand_sld = brand_reg.split(".", 1)[0]
            if not brand_sld:
                continue
            if reg == brand_reg and not is_punycode:
                return []

            brand_skel = to_skeleton(brand_sld)
            dist = damerau_levenshtein(sld, brand_sld)
            technique: str | None = None
            similarity = 0.0

            if skel == brand_skel and (sld != brand_sld or is_punycode):
                technique = "homograph" if (is_punycode or mixed) else "confusable"
                similarity = 1.0
            elif sld == brand_sld and reg != brand_reg:
                technique = "tld_swap"
                similarity = 0.95
            elif brand_sld in sld and sld != brand_sld and any(kw in sld for kw in COMBO_KEYWORDS):
                technique = "combosquat"
                similarity = round(len(brand_sld) / max(1, len(sld)), 3)
            elif is_keyboard_typo(sld, brand_sld):
                technique = "keyboard_typo"
                similarity = round(1.0 - (1 / max(1, len(brand_sld))), 3)
            elif 1 <= dist <= max_dist and len(brand_sld) >= 4:
                technique = "typosquat"
                similarity = round(1.0 - (dist / max(len(sld), len(brand_sld))), 3)
            else:
                continue

            client_ip = str(event.get("client_ip") or "")
            event_id = str(event.get("event_id") or "")
            return [
                Finding(
                    detector_id=self.metadata.id,
                    severity=(
                        severity
                        if technique in ("homograph", "tld_swap")
                        else max(60, severity - 10)
                    ),
                    confidence=0.92 if technique == "homograph" else 0.8,
                    title=(
                        f"{technique.replace('_', ' ').title()} "
                        f"targeting '{brand}' ({raw_domain})"
                    ),
                    reasons=[
                        f"Domain '{decoded}' matches protected brand '{brand}' via {technique} "
                        f"(similarity={similarity}, edit_distance={dist}, mixed_script={mixed})"
                    ],
                    features={
                        "matched_brand": brand,
                        "technique": technique,
                        "similarity_score": similarity,
                        "edit_distance": dist,
                        "is_punycode": is_punycode,
                        "mixed_script": mixed,
                        "decoded_domain": decoded,
                    },
                    evidence_event_ids=[event_id] if event_id else [],
                    client_ip=client_ip,
                    domain=norm_domain,
                    mitre_technique=self.metadata.mitre_technique,
                )
            ]

        return []
