"""Rule-based and statistical DNS threat detectors (v1)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.detection.base import BoundedDetectionState, Detector, DetectorMetadata, Finding
from app.detection.scoring import char_ngram_score, extract_domain_labels, shannon_entropy


def _event_epoch(event: dict[str, Any]) -> float:
    ts = event.get("timestamp")
    if isinstance(ts, datetime):
        return ts.timestamp()
    if isinstance(ts, str):
        try:
            parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return parsed.timestamp()
        except ValueError:
            pass
    return datetime.now(UTC).timestamp()


class NxdomainBurstDetector(Detector):
    """Detects high NXDOMAIN response bursts per client within a sliding window."""

    metadata = DetectorMetadata(
        id="nxdomain_burst",
        name="NXDOMAIN Burst Detector",
        description="Flags clients generating excessive NXDOMAIN responses in a short window.",
        mitre_technique="T1568.002",
    )
    config_schema = {"window_seconds": "int", "threshold": "int", "severity": "int"}

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        if str(event.get("rcode", "")).upper() != "NXDOMAIN":
            return []
        client_ip = str(event.get("client_ip", ""))
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        event_id = str(event.get("event_id", ""))
        window_s = int(self.config.get("window_seconds", 60))
        threshold = int(self.config.get("threshold", 8))
        severity = int(self.config.get("severity", 70))

        evidence = state.record(
            f"nx:{client_ip}", _event_epoch(event), event_id, window_seconds=window_s
        )
        count = len(evidence)
        if count < threshold:
            return []

        return [
            Finding(
                detector_id=self.metadata.id,
                severity=min(100, severity + min(20, count - threshold)),
                confidence=min(0.95, 0.65 + (count - threshold) * 0.03),
                title=f"NXDOMAIN burst from {client_ip} ({count} in {window_s}s)",
                reasons=[
                    f"Client {client_ip} received {count} NXDOMAINs in {window_s}s "
                    f"(threshold: {threshold})"
                ],
                features={
                    "nxdomain_count": count,
                    "threshold": threshold,
                    "window_seconds": window_s,
                },
                evidence_event_ids=evidence[-20:],
                client_ip=client_ip,
                domain=domain,
                window_seconds=window_s,
                mitre_technique=self.metadata.mitre_technique,
                dedup_key=f"{self.metadata.id}:{client_ip}",
            )
        ]


class QueryRateSpikeDetector(Detector):
    """Detects sudden query-rate spikes per client relative to its EWMA baseline."""

    metadata = DetectorMetadata(
        id="query_rate_spike",
        name="Query Rate Spike Detector",
        description="Detects client query-rate spikes above rolling EWMA baseline.",
        mitre_technique="T1071.004",
    )
    config_schema = {
        "window_seconds": "int",
        "min_queries": "int",
        "spike_multiplier": "float",
        "severity": "int",
    }

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        client_ip = str(event.get("client_ip", ""))
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        event_id = str(event.get("event_id", ""))
        window_s = int(self.config.get("window_seconds", 60))
        min_queries = int(self.config.get("min_queries", 25))
        multiplier = float(self.config.get("spike_multiplier", 3.0))
        severity = int(self.config.get("severity", 65))

        evidence = state.record(
            f"rate:{client_ip}", _event_epoch(event), event_id, window_seconds=window_s
        )
        count = len(evidence)
        baseline = state.update_baseline(f"rate_base:{client_ip}", float(count), alpha=0.05)

        if count < min_queries or baseline <= 0.0:
            return []
        ratio = count / max(1.0, baseline)
        if ratio < multiplier:
            return []

        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=min(0.95, 0.6 + min(0.3, (ratio - multiplier) * 0.05)),
                title=f"Query rate spike from {client_ip} ({count} in {window_s}s)",
                reasons=[
                    f"Observed {count} queries in {window_s}s vs baseline {baseline:.1f} "
                    f"({ratio:.1f}x >= {multiplier}x)"
                ],
                features={
                    "query_count": count,
                    "baseline": round(baseline, 2),
                    "spike_ratio": round(ratio, 2),
                    "spike_multiplier": multiplier,
                    "min_queries": min_queries,
                },
                evidence_event_ids=evidence[-20:],
                client_ip=client_ip,
                domain=domain,
                window_seconds=window_s,
                mitre_technique=self.metadata.mitre_technique,
                dedup_key=f"{self.metadata.id}:{client_ip}",
            )
        ]


class SuspiciousTldDetector(Detector):
    """Flags queries targeting configurable high-abuse TLDs."""

    metadata = DetectorMetadata(
        id="suspicious_tld",
        name="Suspicious TLD Detector",
        description="Flags queries to TLDs commonly abused for phishing or C2.",
        mitre_technique="T1071.004",
    )
    config_schema = {"tlds": "list[str]", "severity": "int"}

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        labels = extract_domain_labels(domain)
        if not labels:
            return []
        tld = labels[-1]
        suspicious_tlds = {str(t).lower().lstrip(".") for t in self.config.get("tlds", [])}
        if tld not in suspicious_tlds:
            return []

        client_ip = str(event.get("client_ip", ""))
        event_id = str(event.get("event_id", ""))
        severity = int(self.config.get("severity", 55))
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=0.6,
                title=f"Suspicious TLD .{tld} queried ({domain})",
                reasons=[f"TLD '.{tld}' is in configured suspicious TLD list"],
                features={"tld": tld, "domain": domain},
                evidence_event_ids=[event_id] if event_id else [],
                client_ip=client_ip,
                domain=domain,
                mitre_technique=self.metadata.mitre_technique,
            )
        ]


class LongLabelDepthDetector(Detector):
    """Flags unusually long DNS labels or excessive subdomain depth."""

    metadata = DetectorMetadata(
        id="long_label_depth",
        name="Long Label & Subdomain Depth Detector",
        description="Flags domains with very long labels or deep subdomain nesting.",
        mitre_technique="T1048.003",
    )
    config_schema = {"max_label_length": "int", "max_subdomain_depth": "int", "severity": "int"}

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        labels = extract_domain_labels(domain)
        if not labels:
            return []

        max_len_thresh = int(self.config.get("max_label_length", 35))
        max_depth_thresh = int(self.config.get("max_subdomain_depth", 5))
        severity = int(self.config.get("severity", 68))

        max_label = max(len(lbl) for lbl in labels)
        depth = len(labels)
        reasons: list[str] = []
        if max_label >= max_len_thresh:
            reasons.append(f"Max label length {max_label} >= threshold {max_len_thresh}")
        if depth >= max_depth_thresh:
            reasons.append(f"Subdomain depth {depth} >= threshold {max_depth_thresh}")

        if not reasons:
            return []

        client_ip = str(event.get("client_ip", ""))
        event_id = str(event.get("event_id", ""))
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=0.8 if len(reasons) == 2 else 0.7,
                title=f"Anomalous domain structure ({domain[:60]})",
                reasons=reasons,
                features={
                    "max_label_length": max_label,
                    "max_label_threshold": max_len_thresh,
                    "subdomain_depth": depth,
                    "max_depth_threshold": max_depth_thresh,
                },
                evidence_event_ids=[event_id] if event_id else [],
                client_ip=client_ip,
                domain=domain,
                mitre_technique=self.metadata.mitre_technique,
            )
        ]


class RecordAbuseDetector(Detector):
    """Detects repeated TXT, NULL, or ANY queries per client."""

    metadata = DetectorMetadata(
        id="record_abuse",
        name="TXT / NULL / ANY Record Abuse Detector",
        description="Flags clients issuing bursts of TXT, NULL, or ANY queries.",
        mitre_technique="T1071.004",
    )
    config_schema = {
        "window_seconds": "int",
        "threshold": "int",
        "record_types": "list[str]",
        "severity": "int",
    }

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        qtype = str(event.get("qtype", "")).upper()
        watched = {
            str(rt).upper()
            for rt in self.config.get("record_types", ["TXT", "NULL", "TYPE10", "ANY"])
        }
        if qtype not in watched:
            return []

        client_ip = str(event.get("client_ip", ""))
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        event_id = str(event.get("event_id", ""))
        window_s = int(self.config.get("window_seconds", 60))
        threshold = int(self.config.get("threshold", 6))
        severity = int(self.config.get("severity", 62))

        evidence = state.record(
            f"rec:{client_ip}:{qtype}", _event_epoch(event), event_id, window_seconds=window_s
        )
        count = len(evidence)
        if count < threshold:
            return []

        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=0.75,
                title=f"{qtype} record burst from {client_ip} ({count} in {window_s}s)",
                reasons=[
                    f"Client {client_ip} sent {count} {qtype} queries in {window_s}s "
                    f"(threshold: {threshold})"
                ],
                features={
                    "qtype": qtype,
                    "count": count,
                    "threshold": threshold,
                    "window_seconds": window_s,
                },
                evidence_event_ids=evidence[-20:],
                client_ip=client_ip,
                domain=domain,
                window_seconds=window_s,
                mitre_technique=self.metadata.mitre_technique,
                dedup_key=f"{self.metadata.id}:{client_ip}:{qtype}",
            )
        ]


class BlocklistMatchDetector(Detector):
    """Matches queried domains (exact or parent domain) against imported blocklist."""

    metadata = DetectorMetadata(
        id="blocklist_match",
        name="Blocklist Match Detector",
        description="Flags queries matching imported threat-intel/blocklist domains.",
        mitre_technique="T1071.004",
    )
    config_schema = {"severity": "int"}

    def __init__(
        self, config: dict[str, Any] | None = None, blocklist_domains: dict[str, str] | None = None
    ) -> None:
        super().__init__(config)
        self.blocklist_domains: dict[str, str] = (
            blocklist_domains if blocklist_domains is not None else {}
        )

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        if not self.blocklist_domains:
            return []
        domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
        if not domain:
            return []

        labels = domain.split(".")
        matched_domain: str | None = None
        for idx in range(len(labels) - 1):
            candidate = ".".join(labels[idx:])
            if candidate in self.blocklist_domains:
                matched_domain = candidate
                break

        if matched_domain is None:
            return []

        source = self.blocklist_domains[matched_domain]
        client_ip = str(event.get("client_ip", ""))
        event_id = str(event.get("event_id", ""))
        severity = int(self.config.get("severity", 90))
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=0.95,
                title=f"Blocklist hit: {domain} (feed: {source})",
                reasons=[
                    f"Domain '{domain}' matched blocklist entry '{matched_domain}' from '{source}'"
                ],
                features={"matched_entry": matched_domain, "source": source},
                evidence_event_ids=[event_id] if event_id else [],
                client_ip=client_ip,
                domain=domain,
                mitre_technique=self.metadata.mitre_technique,
            )
        ]


class EntropyNgramDetector(Detector):
    """Flags high Shannon-entropy + anomalous character n-gram domain labels."""

    metadata = DetectorMetadata(
        id="entropy_ngram",
        name="Shannon Entropy & N-Gram Detector",
        description="Scores domain labels for algorithmic randomness (DGA/tunneling signal).",
        mitre_technique="T1568.002",
    )
    config_schema = {
        "min_label_length": "int",
        "entropy_threshold": "float",
        "ngram_threshold": "float",
        "severity": "int",
    }

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        labels = extract_domain_labels(domain)
        if len(labels) < 2:
            return []

        min_len = int(self.config.get("min_label_length", 12))
        ent_thresh = float(self.config.get("entropy_threshold", 3.6))
        ng_thresh = float(self.config.get("ngram_threshold", 0.60))
        severity = int(self.config.get("severity", 72))

        # Inspect non-TLD labels
        candidates = [lbl for lbl in labels[:-1] if len(lbl) >= min_len]
        if not candidates:
            return []

        best_label = max(candidates, key=shannon_entropy)
        ent = shannon_entropy(best_label)
        ng = char_ngram_score(best_label)

        if ent < ent_thresh or ng < ng_thresh:
            return []

        client_ip = str(event.get("client_ip", ""))
        event_id = str(event.get("event_id", ""))
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=round(
                    min(0.95, 0.55 + (ent - ent_thresh) * 0.2 + (ng - ng_thresh) * 0.3), 2
                ),
                title=f"High-entropy / anomalous label in {domain[:60]}",
                reasons=[
                    f"Label '{best_label[:32]}' entropy {ent} >= {ent_thresh} "
                    f"and n-gram score {ng} >= {ng_thresh}"
                ],
                features={
                    "label": best_label,
                    "shannon_entropy": ent,
                    "entropy_threshold": ent_thresh,
                    "ngram_score": ng,
                    "ngram_threshold": ng_thresh,
                },
                evidence_event_ids=[event_id] if event_id else [],
                client_ip=client_ip,
                domain=domain,
                mitre_technique=self.metadata.mitre_technique,
            )
        ]
