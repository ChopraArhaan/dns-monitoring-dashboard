"""Detector registry, allowlist matcher, and dynamic configuration manager."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

from app.behavioral.beaconing import BeaconingDetector
from app.detection.advanced_detectors import (
    DnsRebindingDetector,
    DnsSpoofingDetector,
    DnsTunnelingDetector,
    FastFluxDetector,
)
from app.detection.base import BoundedDetectionState, Detector, Finding
from app.detection.config import DetectionConfig, load_detection_config
from app.detection.detectors import (
    BlocklistMatchDetector,
    EntropyNgramDetector,
    LongLabelDepthDetector,
    NxdomainBurstDetector,
    QueryRateSpikeDetector,
    RecordAbuseDetector,
    SuspiciousTldDetector,
)
from app.detection.dga import MlDgaDetector
from app.detection.typosquat import TyposquatHomographDetector


class DetectorRegistry:
    """Holds active detectors, allowlist rules, and bounded detection state."""

    def __init__(self, config_path: str | Path = "detection_rules.yaml") -> None:
        self._config_path = Path(config_path)
        self.config: DetectionConfig = load_detection_config(self._config_path)
        self.state = BoundedDetectionState(
            max_keys=self.config.max_state_keys,
            ttl_seconds=self.config.state_ttl_seconds,
        )
        self.blocklist_domains: dict[str, str] = {}
        self.protected_brands: list[str] = list(
            self.config.detectors.get("typosquat_homograph", {}).get("brands", [])
        )
        self.db_allow_domains: set[str] = set()
        self.db_allow_clients: set[str] = set()
        self.db_allow_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._detectors: dict[str, Detector] = {}
        self._build_detectors()

    def _build_detectors(self) -> None:
        d_cfg = self.config.detectors
        instances: list[Detector] = [
            NxdomainBurstDetector(d_cfg.get("nxdomain_burst")),
            QueryRateSpikeDetector(d_cfg.get("query_rate_spike")),
            SuspiciousTldDetector(d_cfg.get("suspicious_tld")),
            LongLabelDepthDetector(d_cfg.get("long_label_depth")),
            RecordAbuseDetector(d_cfg.get("record_abuse")),
            BlocklistMatchDetector(d_cfg.get("blocklist_match"), self.blocklist_domains),
            EntropyNgramDetector(d_cfg.get("entropy_ngram")),
            # Phase 5 advanced detectors
            DnsTunnelingDetector(d_cfg.get("dns_tunneling")),
            MlDgaDetector(d_cfg.get("ml_dga")),
            FastFluxDetector(d_cfg.get("fast_flux")),
            DnsSpoofingDetector(d_cfg.get("dns_spoofing")),
            DnsRebindingDetector(d_cfg.get("dns_rebinding")),
            TyposquatHomographDetector(d_cfg.get("typosquat_homograph"), self.protected_brands),
            # Phase 6 behavioral detectors
            BeaconingDetector(d_cfg.get("c2_beaconing")),
        ]
        self._detectors = {d.metadata.id: d for d in instances}

    def reload_config(self) -> DetectionConfig:
        """Hot-reload YAML configuration and update existing detector instances."""
        self.config = load_detection_config(self._config_path)
        for det_id, det in self._detectors.items():
            if det_id in self.config.detectors:
                det.configure(self.config.detectors[det_id])
        return self.config

    def set_db_allowlist(self, entries: list[tuple[str, str]]) -> None:
        """Refresh in-memory allowlist cache from DB (entry_type, value)."""
        domains: set[str] = set()
        clients: set[str] = set()
        cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry_type, value in entries:
            val = value.strip().lower()
            if entry_type == "domain":
                domains.add(val.strip("."))
            elif entry_type == "client_ip":
                clients.add(val)
            elif entry_type == "cidr":
                try:
                    cidrs.append(ipaddress.ip_network(val, strict=False))
                except ValueError:
                    continue
        self.db_allow_domains = domains
        self.db_allow_clients = clients
        self.db_allow_cidrs = cidrs

    def set_blocklist(self, entries: dict[str, str]) -> None:
        """Replace in-memory blocklist mapping {domain: source}."""
        self.blocklist_domains.clear()
        self.blocklist_domains.update(entries)

    def set_protected_brands(self, brands: list[str]) -> None:
        """Replace in-memory protected brand list."""
        self.protected_brands.clear()
        self.protected_brands.extend(b.strip(".").lower() for b in brands if b.strip())

    def is_allowlisted(self, client_ip: str | None, domain: str | None) -> bool:
        """Return True if client_ip or domain matches YAML or DB allowlists."""
        clean_dom = (domain or "").strip(".").lower()
        clean_ip = (client_ip or "").strip().lower()

        all_domains = {
            d.strip(".").lower() for d in self.config.allowlist.domains
        } | self.db_allow_domains
        if clean_dom:
            for allowed in all_domains:
                if clean_dom == allowed or clean_dom.endswith(f".{allowed}"):
                    return True

        all_clients = {
            c.strip().lower() for c in self.config.allowlist.clients
        } | self.db_allow_clients
        if clean_ip and clean_ip in all_clients:
            return True

        if clean_ip:
            try:
                ip_obj = ipaddress.ip_address(clean_ip)
                yaml_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
                for raw_cidr in self.config.allowlist.cidrs:
                    try:
                        yaml_cidrs.append(ipaddress.ip_network(raw_cidr, strict=False))
                    except ValueError:
                        continue
                for net in yaml_cidrs + self.db_allow_cidrs:
                    if ip_obj in net:
                        return True
            except ValueError:
                pass

        return False

    def list_detectors(self) -> list[dict[str, Any]]:
        """Return metadata, enabled state, status, and config for all registered detectors."""
        return [
            {
                "id": det.metadata.id,
                "name": det.metadata.name,
                "description": det.metadata.description,
                "mitre_technique": det.metadata.mitre_technique,
                "enabled": det.enabled,
                "status": getattr(det, "status", "ready"),
                "config": det.config,
                "config_schema": det.config_schema,
            }
            for det in self._detectors.values()
        ]

    def get_detector(self, detector_id: str) -> Detector | None:
        """Look up a detector by ID."""
        return self._detectors.get(detector_id)

    def evaluate_event(self, event: dict[str, Any]) -> list[Finding]:
        """Run all enabled detectors against one event (respecting allowlist)."""
        client_ip = str(event.get("client_ip") or "")
        domain = str(event.get("qname_norm") or event.get("qname") or "")
        if self.is_allowlisted(client_ip, domain):
            return []

        findings: list[Finding] = []
        for det in self._detectors.values():
            if not det.enabled:
                continue
            findings.extend(det.analyze(event, self.state))
        return findings
