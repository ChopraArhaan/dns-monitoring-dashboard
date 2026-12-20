"""Safe, SHA-256-verified ML DGA detector using pure-Python linear inference (no pickle)."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from app.detection.base import BoundedDetectionState, Detector, DetectorMetadata, Finding
from app.detection.psl import registered_domain
from app.detection.scoring import char_ngram_score, shannon_entropy

FEATURE_NAMES = [
    "length",
    "entropy",
    "ngram_score",
    "vowel_ratio",
    "digit_ratio",
    "consonant_run_max",
    "unique_char_ratio",
    "hyphen_ratio",
    "hex_char_ratio",
]
VOWELS = frozenset("aeiou")
HEX_CHARS = frozenset("0123456789abcdef")


def extract_dga_features(domain: str) -> dict[str, float]:
    """Extract pure lexical features from a domain's SLD (no data leakage)."""
    reg = registered_domain(domain)
    sld = reg.split(".", 1)[0].lower() if reg else domain.strip(".").lower()
    length = max(1, len(sld))

    vowel_count = sum(1 for c in sld if c in VOWELS)
    digit_count = sum(1 for c in sld if c.isdigit())
    hyphen_count = sum(1 for c in sld if c == "-")
    hex_count = sum(1 for c in sld if c in HEX_CHARS)

    max_run = 0
    cur_run = 0
    for c in sld:
        if c.isalpha() and c not in VOWELS:
            cur_run += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 0

    return {
        "length": float(len(sld)),
        "entropy": shannon_entropy(sld),
        "ngram_score": char_ngram_score(sld),
        "vowel_ratio": round(vowel_count / length, 4),
        "digit_ratio": round(digit_count / length, 4),
        "consonant_run_max": float(max_run),
        "unique_char_ratio": round(len(set(sld)) / length, 4),
        "hyphen_ratio": round(hyphen_count / length, 4),
        "hex_char_ratio": round(hex_count / length, 4),
    }


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-min(z, 60.0)))
    ez = math.exp(max(z, -60.0))
    return ez / (1.0 + ez)


class MlDgaDetector(Detector):
    """Hash-verified logistic regression DGA classifier with SHAP-lite explanations."""

    metadata = DetectorMetadata(
        id="ml_dga",
        name="ML DGA Classifier",
        description=(
            "Lexical logistic-regression DGA classifier loaded safely from SHA-256-verified JSON "
            "(disables itself gracefully if the model artifact is missing)."
        ),
        mitre_technique="T1568.002",
    )
    config_schema = {"model_path": "str", "threshold": "float", "severity": "int"}

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self.model_path = Path(str(self.config.get("model_path", "models/dga_model.json")))
        self.manifest_path = self.model_path.with_name("dga_manifest.json")
        self.model: dict[str, Any] | None = None
        self.status: str = "model_missing"
        self.load_model()

    def load_model(self) -> bool:
        """Load and SHA-256-verify the JSON model artifact without unpickling."""
        if not self.model_path.exists():
            self.model = None
            self.status = "model_missing"
            self.enabled = False
            return False

        raw_bytes = self.model_path.read_bytes()
        actual_sha = hashlib.sha256(raw_bytes.replace(b"\r\n", b"\n")).hexdigest()
        if self.manifest_path.exists():
            manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            expected_sha = manifest.get("model_sha256")
            if expected_sha and actual_sha != expected_sha:
                self.model = None
                self.status = "hash_mismatch"
                self.enabled = False
                return False

        self.model = json.loads(raw_bytes.decode("utf-8"))
        self.status = "ready"
        return True

    def score_domain(self, domain: str) -> tuple[float, dict[str, float], list[tuple[str, float]]]:
        """Compute probability, lexical features, and top contributing features (SHAP-lite)."""
        assert self.model is not None
        feats = extract_dga_features(domain)
        names: list[str] = self.model["feature_names"]
        means: list[float] = self.model["scaler_mean"]
        scales: list[float] = self.model["scaler_scale"]
        coefs: list[float] = self.model["coef"]
        z_sum = float(self.model["intercept"])

        contributions: list[tuple[str, float]] = []
        for name, mu, sigma, w in zip(names, means, scales, coefs, strict=True):
            z_val = (feats[name] - mu) / (sigma if sigma > 1e-9 else 1.0)
            contrib = w * z_val
            z_sum += contrib
            contributions.append((name, round(contrib, 4)))

        contributions.sort(key=lambda pair: abs(pair[1]), reverse=True)
        return round(_sigmoid(z_sum), 4), feats, contributions[:4]

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        if self.model is None or self.status != "ready":
            return []

        domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
        if not domain or "." not in domain:
            return []

        threshold = float(self.config.get("threshold", self.model.get("threshold", 0.65)))
        prob, feats, top_contribs = self.score_domain(domain)
        if prob < threshold:
            return []

        client_ip = str(event.get("client_ip") or "")
        event_id = str(event.get("event_id") or "")
        severity = int(self.config.get("severity", 76))
        contrib_summary = ", ".join(f"{k}={v:+.2f}" for k, v in top_contribs)
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=min(100, int(severity + max(0.0, (prob - threshold) * 40))),
                confidence=prob,
                title=f"ML DGA probability {prob:.2f} for {domain}",
                reasons=[
                    f"DGA classifier score {prob:.3f} >= threshold {threshold:.2f}",
                    f"Top contributing features: {contrib_summary}",
                ],
                features={
                    **feats,
                    "dga_probability": prob,
                    "threshold": threshold,
                    "top_contributors": dict(top_contribs),
                },
                evidence_event_ids=[event_id] if event_id else [],
                client_ip=client_ip,
                domain=domain,
                mitre_technique=self.metadata.mitre_technique,
            )
        ]
