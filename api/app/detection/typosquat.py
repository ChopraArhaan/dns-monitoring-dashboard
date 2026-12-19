"""Typosquatting and IDN/punycode homograph detector against protected brands."""

from __future__ import annotations

from typing import Any

from app.detection.base import BoundedDetectionState, Detector, DetectorMetadata, Finding
from app.detection.psl import registered_domain

# Minimal Unicode confusable map (Cyrillic & Greek lookalikes -> ASCII skeleton)
CONFUSABLE_MAP: dict[int, str] = {
    ord("а"): "a",  # Cyrillic a
    ord("е"): "e",  # Cyrillic e
    ord("о"): "o",  # Cyrillic o
    ord("р"): "p",  # Cyrillic er
    ord("с"): "c",  # Cyrillic es
    ord("у"): "y",  # Cyrillic u
    ord("х"): "x",  # Cyrillic ha
    ord("і"): "i",  # Cyrillic dotted i
    ord("ѕ"): "s",  # Cyrillic dze
    ord("α"): "a",  # Greek alpha
    ord("ε"): "e",  # Greek epsilon
    ord("ο"): "o",  # Greek omicron
    ord("ρ"): "p",  # Greek rho
    ord("0"): "o",
    ord("1"): "l",
    ord("3"): "e",
    ord("5"): "s",
}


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
    mapped = text.translate(CONFUSABLE_MAP)
    return mapped.replace("rn", "m").replace("vv", "w")


def levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


class TyposquatHomographDetector(Detector):
    """Flags lookalike typosquatting and IDN homograph domains against protected brands."""

    metadata = DetectorMetadata(
        id="typosquat_homograph",
        name="Typosquatting & IDN Homograph Detector",
        description=(
            "Detects edit-distance typosquats and punycode/Unicode homographs of protected brands."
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
        skel = to_skeleton(sld)

        for brand in self.protected_brands:
            brand_reg = registered_domain(brand)
            brand_sld = brand_reg.split(".", 1)[0]
            if not brand_sld:
                continue
            # Exact match to the legitimate protected domain is benign
            if reg == brand_reg and not is_punycode:
                return []

            brand_skel = to_skeleton(brand_sld)
            technique: str | None = None
            dist = levenshtein(sld, brand_sld)

            if skel == brand_skel and (sld != brand_sld or is_punycode):
                technique = "homograph" if is_punycode else "confusable"
                similarity = 1.0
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
                    severity=severity if technique == "homograph" else max(60, severity - 10),
                    confidence=0.9 if technique == "homograph" else 0.78,
                    title=f"{technique.title()} targeting '{brand}' ({raw_domain})",
                    reasons=[
                        f"Domain '{decoded}' matches protected brand '{brand}' via {technique} "
                        f"(similarity={similarity}, edit_distance={dist})"
                    ],
                    features={
                        "matched_brand": brand,
                        "technique": technique,
                        "similarity_score": similarity,
                        "edit_distance": dist,
                        "is_punycode": is_punycode,
                        "decoded_domain": decoded,
                    },
                    evidence_event_ids=[event_id] if event_id else [],
                    client_ip=client_ip,
                    domain=norm_domain,
                    mitre_technique=self.metadata.mitre_technique,
                )
            ]

        return []
