"""Advanced threat detectors: DNS tunneling, fast-flux, spoofing, and DNS rebinding."""

from __future__ import annotations

import ipaddress
import math
from collections import OrderedDict, deque
from datetime import UTC, datetime
from typing import Any

from app.detection.base import BoundedDetectionState, Detector, DetectorMetadata, Finding
from app.detection.psl import registered_domain
from app.detection.scoring import shannon_entropy

LOCAL_SUFFIXES = (".local", ".internal", ".lan", ".arpa", ".localhost", ".corp")


def _event_epoch(event: dict[str, Any]) -> float:
    ts = event.get("timestamp")
    if isinstance(ts, datetime):
        return ts.timestamp()
    if isinstance(ts, str):
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
    return datetime.now(UTC).timestamp()


def _extract_ips(event: dict[str, Any]) -> list[str]:
    ips: list[str] = []
    for ans in event.get("answers") or []:
        if not isinstance(ans, dict):
            continue
        rtype = str(ans.get("rtype", "")).upper()
        if rtype in ("A", "AAAA"):
            val = str(ans.get("value", "")).strip()
            if val:
                ips.append(val)
    return ips


class DnsTunnelingDetector(Detector):
    """Detects DNS tunneling/exfiltration via per-(client, eTLD+1) window statistics."""

    metadata = DetectorMetadata(
        id="dns_tunneling",
        name="DNS Tunneling / Exfiltration Detector",
        description=(
            "Flags iodine/dnscat2-style tunneling using unique-subdomain ratio, bytes/min, "
            "label entropy, TXT/NULL/CNAME share, and query periodicity."
        ),
        mitre_technique="T1071.004",
    )
    config_schema = {
        "window_seconds": "int",
        "min_queries": "int",
        "min_unique_subdomains": "int",
        "min_entropy": "float",
        "min_bytes_per_min": "float",
        "severity": "int",
    }

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._records: OrderedDict[str, deque[tuple[float, str, str, str, int, float]]] = (
            OrderedDict()
        )
        self._max_keys = 5000

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
        if not domain or domain.endswith((".arpa", ".local", ".internal")):
            return []

        reg = registered_domain(domain)
        if not reg or domain == reg:
            return []
        subdomain = domain[: -(len(reg) + 1)] if domain.endswith(f".{reg}") else ""
        if not subdomain:
            return []

        client_ip = str(event.get("client_ip") or "")
        event_id = str(event.get("event_id") or "")
        qtype = str(event.get("qtype") or "A").upper()
        pkt_size = int(event.get("packet_size") or 0)
        ts = _event_epoch(event)
        window_s = int(self.config.get("window_seconds", 60))
        min_queries = int(self.config.get("min_queries", 6))
        min_unique = int(self.config.get("min_unique_subdomains", 5))
        min_entropy = float(self.config.get("min_entropy", 3.3))
        min_bpm = float(self.config.get("min_bytes_per_min", 400.0))
        severity = int(self.config.get("severity", 85))

        # Ignore common benign DKIM/SPF TXT lookups
        if subdomain.startswith(("_dmarc", "_domainkey")) or "._domainkey." in domain:
            return []

        key = f"{client_ip}:{reg}"
        dq = self._records.get(key)
        if dq is None:
            if len(self._records) >= self._max_keys:
                self._records.popitem(last=False)
            dq = deque()
            self._records[key] = dq
        else:
            self._records.move_to_end(key)

        ent = shannon_entropy(subdomain)
        dq.append((ts, event_id, subdomain, qtype, pkt_size, ent))
        cutoff = ts - window_s
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        total = len(dq)
        if total < min_queries:
            return []

        unique_subs = {item[2] for item in dq}
        unique_ratio = len(unique_subs) / total
        mean_entropy = sum(item[5] for item in dq) / total
        max_sub_len = max(len(item[2]) for item in dq)
        total_bytes = sum(item[4] for item in dq)
        bytes_per_min = (total_bytes / max(1.0, float(window_s))) * 60.0
        tunnel_type_share = (
            sum(1 for item in dq if item[3] in ("TXT", "NULL", "TYPE10", "CNAME")) / total
        )

        # Periodicity: coefficient of variation of inter-query intervals
        intervals = [dq[i][0] - dq[i - 1][0] for i in range(1, total) if dq[i][0] >= dq[i - 1][0]]
        periodicity_cv = 1.0
        if len(intervals) >= 3:
            mean_iv = sum(intervals) / len(intervals)
            if mean_iv > 0:
                var = sum((x - mean_iv) ** 2 for x in intervals) / len(intervals)
                periodicity_cv = round(math.sqrt(var) / mean_iv, 3)

        is_tunnel = (
            len(unique_subs) >= min_unique
            and unique_ratio >= 0.75
            and mean_entropy >= min_entropy
            and (bytes_per_min >= min_bpm or max_sub_len >= 28 or tunnel_type_share >= 0.5)
        )
        if not is_tunnel:
            return []

        evidence = [item[1] for item in dq if item[1]][-25:]
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=round(min(0.96, 0.7 + (mean_entropy - min_entropy) * 0.15), 2),
                title=f"Potential DNS tunneling to {reg} from {client_ip}",
                reasons=[
                    f"{len(unique_subs)}/{total} unique subdomains ({unique_ratio:.0%}) "
                    f"with mean entropy {mean_entropy:.2f} >= {min_entropy}",
                    f"Traffic volume {bytes_per_min:.0f} B/min, "
                    f"TXT/NULL/CNAME share {tunnel_type_share:.0%}",
                ],
                features={
                    "registered_domain": reg,
                    "query_count": total,
                    "unique_subdomains": len(unique_subs),
                    "unique_ratio": round(unique_ratio, 3),
                    "mean_entropy": round(mean_entropy, 3),
                    "max_subdomain_len": max_sub_len,
                    "bytes_per_min": round(bytes_per_min, 1),
                    "tunnel_type_share": round(tunnel_type_share, 3),
                    "periodicity_cv": periodicity_cv,
                },
                evidence_event_ids=evidence,
                client_ip=client_ip,
                domain=reg,
                window_seconds=window_s,
                mitre_technique=self.metadata.mitre_technique,
                dedup_key=f"{self.metadata.id}:{client_ip}:{reg}",
            )
        ]


class FastFluxDetector(Detector):
    """Detects fast-flux hosting (many distinct A/AAAA IPs + low TTLs)."""

    metadata = DetectorMetadata(
        id="fast_flux",
        name="Fast-Flux Hosting Detector",
        description="Flags domains rotating rapidly across many distinct IPs with low TTLs.",
        mitre_technique="T1568.001",
    )
    config_schema = {
        "window_seconds": "int",
        "min_unique_ips": "int",
        "max_ttl": "int",
        "severity": "int",
    }

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._domain_ips: OrderedDict[str, deque[tuple[float, str, str]]] = OrderedDict()
        self._max_keys = 5000

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        ips = _extract_ips(event)
        ttl_min = event.get("ttl_min")
        if not ips or ttl_min is None:
            return []

        max_ttl = int(self.config.get("max_ttl", 300))
        if int(ttl_min) > max_ttl:
            return []

        domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
        reg = registered_domain(domain)
        if not reg:
            return []

        window_s = int(self.config.get("window_seconds", 300))
        min_ips = int(self.config.get("min_unique_ips", 5))
        severity = int(self.config.get("severity", 78))
        ts = _event_epoch(event)
        event_id = str(event.get("event_id") or "")

        dq = self._domain_ips.get(reg)
        if dq is None:
            if len(self._domain_ips) >= self._max_keys:
                self._domain_ips.popitem(last=False)
            dq = deque()
            self._domain_ips[reg] = dq
        else:
            self._domain_ips.move_to_end(reg)

        for ip in ips:
            dq.append((ts, ip, event_id))
        cutoff = ts - window_s
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        unique_ips = sorted({item[1] for item in dq})
        if len(unique_ips) < min_ips:
            return []

        evidence = list(dict.fromkeys(item[2] for item in dq if item[2]))[-20:]
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=0.78,
                title=f"Fast-flux behavior on {reg} ({len(unique_ips)} IPs, TTL {ttl_min}s)",
                reasons=[
                    f"Domain '{reg}' resolved to {len(unique_ips)} unique IPs in {window_s}s "
                    f"(threshold: {min_ips}) with low TTL {ttl_min}s (<= {max_ttl}s)"
                ],
                features={
                    "registered_domain": reg,
                    "unique_ip_count": len(unique_ips),
                    "sample_ips": unique_ips[:10],
                    "ttl_min": int(ttl_min),
                    "max_ttl_threshold": max_ttl,
                },
                evidence_event_ids=evidence,
                client_ip=str(event.get("client_ip") or ""),
                domain=reg,
                window_seconds=window_s,
                mitre_technique=self.metadata.mitre_technique,
                dedup_key=f"{self.metadata.id}:{reg}",
            )
        ]


class DnsSpoofingDetector(Detector):
    """Detects unsolicited DNS responses and conflicting answers for the same query."""

    metadata = DetectorMetadata(
        id="dns_spoofing",
        name="DNS Spoofing / Cache-Poisoning Heuristics",
        description="Flags unsolicited responses and conflicting answers for the same TXID/domain.",
        mitre_technique="T1557",
    )
    config_schema = {"severity": "int"}

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._seen_answers: OrderedDict[tuple[str, str, int], set[str]] = OrderedDict()
        self._max_keys = 5000

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        severity = int(self.config.get("severity", 88))
        status = str(event.get("status") or "")
        client_ip = str(event.get("client_ip") or "")
        domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
        event_id = str(event.get("event_id") or "")
        txid = event.get("txid")

        if status == "unsolicited_response":
            return [
                Finding(
                    detector_id=self.metadata.id,
                    severity=severity,
                    confidence=0.82,
                    title=f"Unsolicited DNS response for {domain} to {client_ip}",
                    reasons=[
                        f"Received DNS response (TXID={txid}) for '{domain}' with no matching query"
                    ],
                    features={"txid": txid, "status": status, "answers": _extract_ips(event)},
                    evidence_event_ids=[event_id] if event_id else [],
                    client_ip=client_ip,
                    domain=domain,
                    mitre_technique=self.metadata.mitre_technique,
                )
            ]

        ips = set(_extract_ips(event))
        if ips and txid is not None and domain:
            key = (client_ip, domain, int(txid))
            prev = self._seen_answers.get(key)
            if prev is None:
                if len(self._seen_answers) >= self._max_keys:
                    self._seen_answers.popitem(last=False)
                self._seen_answers[key] = ips
            else:
                self._seen_answers.move_to_end(key)
                if prev != ips:
                    return [
                        Finding(
                            detector_id=self.metadata.id,
                            severity=min(100, severity + 5),
                            confidence=0.88,
                            title=f"Conflicting DNS answers for {domain} (TXID={txid})",
                            reasons=[
                                f"Conflicting A/AAAA answers for '{domain}' TXID={txid}: "
                                f"{sorted(prev)} vs {sorted(ips)}"
                            ],
                            features={
                                "txid": int(txid),
                                "previous_ips": sorted(prev),
                                "conflicting_ips": sorted(ips),
                            },
                            evidence_event_ids=[event_id] if event_id else [],
                            client_ip=client_ip,
                            domain=domain,
                            mitre_technique=self.metadata.mitre_technique,
                        )
                    ]

        return []


class DnsRebindingDetector(Detector):
    """Detects public domains resolving to private, loopback, or link-local IPs."""

    metadata = DetectorMetadata(
        id="dns_rebinding",
        name="DNS Rebinding Detector",
        description="Flags public domain names resolving to RFC1918, loopback, or link-local IPs.",
        mitre_technique="T1557",
    )
    config_schema = {"severity": "int"}

    def analyze(self, event: dict[str, Any], state: BoundedDetectionState) -> list[Finding]:
        domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
        if not domain or domain == "localhost" or domain.endswith(LOCAL_SUFFIXES):
            return []

        ips = _extract_ips(event)
        if not ips:
            return []

        flagged: list[str] = []
        for raw_ip in ips:
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_unspecified
            ):
                flagged.append(raw_ip)

        if not flagged:
            return []

        client_ip = str(event.get("client_ip") or "")
        event_id = str(event.get("event_id") or "")
        severity = int(self.config.get("severity", 84))
        return [
            Finding(
                detector_id=self.metadata.id,
                severity=severity,
                confidence=0.86,
                title=f"DNS rebinding: public domain {domain} -> private IP {flagged[0]}",
                reasons=[
                    f"Public domain '{domain}' resolved to internal/non-routable IP(s): "
                    f"{', '.join(flagged)}"
                ],
                features={"domain": domain, "flagged_ips": flagged, "all_ips": ips},
                evidence_event_ids=[event_id] if event_id else [],
                client_ip=client_ip,
                domain=domain,
                mitre_technique=self.metadata.mitre_technique,
            )
        ]
