"""Attack-chain correlation engine, MITRE ATT&CK validation & XSS-safe note sanitizer."""

from __future__ import annotations

import html
import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.psl import registered_domain
from app.models.alert import Alert
from app.models.investigation import Incident

PINNED_MITRE_PATH = Path(__file__).resolve().parent / "mitre_attack_pinned.json"


def sanitize_note_text(raw_text: str) -> str:
    """Strictly HTML-escape untrusted analyst notes or DNS/TXT evidence against XSS."""
    return html.escape(raw_text, quote=True)


def load_pinned_mitre() -> dict[str, Any]:
    """Load pinned MITRE ATT&CK Enterprise DNS-relevant subset."""
    if not PINNED_MITRE_PATH.exists():
        return {"metadata": {}, "techniques": {}}
    loaded = json.loads(PINNED_MITRE_PATH.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {"metadata": {}, "techniques": {}}


def load_mitre_map(config_path: str = "mitre_map.yaml") -> dict[str, list[str]]:
    """Load detector -> MITRE ATT&CK technique IDs mapping from YAML."""
    p = Path(config_path)
    if p.exists():
        try:
            loaded = yaml.safe_load(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("mappings"), dict):
                return {
                    str(k): [str(t) for t in v]
                    for k, v in loaded["mappings"].items()
                    if isinstance(v, list)
                }
        except (OSError, yaml.YAMLError):
            pass
    return {
        "dns_tunneling": ["T1071.004", "T1048.003"],
        "ml_dga": ["T1568.002"],
        "fast_flux": ["T1568.001"],
        "c2_beaconing": ["T1071.004"],
        "typosquat_homograph": ["T1583.001"],
    }


def validate_mitre_map(mitre_map: dict[str, list[str]]) -> list[str]:
    """Validate every mapped technique ID against pinned ATT&CK data; returns unknown IDs."""
    techniques = load_pinned_mitre().get("techniques", {})
    unknown: list[str] = []
    for detector_id, tids in mitre_map.items():
        for tid in tids:
            if tid not in techniques:
                unknown.append(f"{detector_id}:{tid}")
    return unknown


def load_correlation_config(config_path: str = "correlation_rules.yaml") -> dict[str, Any]:
    """Load attack-chain correlation rules and hub allowlist from YAML."""
    p = Path(config_path)
    if p.exists():
        try:
            loaded = yaml.safe_load(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
        except (OSError, yaml.YAMLError):
            pass
    return {
        "time_window_seconds": 3600,
        "min_link_score": 1.0,
        "weights": {
            "shared_client": 1.2,
            "shared_domain": 1.5,
            "shared_etld1": 1.0,
            "kill_chain_progression": 0.8,
        },
        "hub_allowlist": ["google.com", "cloudflare.com", "8.8.8.8", "1.1.1.1"],
        "hub_client_threshold": 5,
        "escalation": {
            "corroborated_min_distinct_detectors": 2,
            "beaconing_corroborated_severity": 82,
        },
    }


def correlate_alerts_in_memory(
    alerts: list[Alert],
    *,
    config: dict[str, Any] | None = None,
    mitre_map: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    """Group related alerts into explainable multi-stage incidents using hub penalty."""
    if not alerts:
        return []
    cfg = config or load_correlation_config()
    mmap = mitre_map or load_mitre_map()
    pinned_techs = load_pinned_mitre().get("techniques", {})

    window_s = float(cfg.get("time_window_seconds", 3600))
    min_link = float(cfg.get("min_link_score", 1.0))
    weights = cfg.get("weights") or {}
    w_client = float(weights.get("shared_client", 1.2))
    w_dom = float(weights.get("shared_domain", 1.5))
    w_etld = float(weights.get("shared_etld1", 1.0))
    hub_allow = {str(h).strip().lower() for h in (cfg.get("hub_allowlist") or [])}
    hub_thresh = int(cfg.get("hub_client_threshold", 5))
    esc_cfg = cfg.get("escalation") or {}
    esc_min_det = int(esc_cfg.get("corroborated_min_distinct_detectors", 2))
    bcn_esc_sev = int(esc_cfg.get("beaconing_corroborated_severity", 82))

    # Dynamic popularity penalty: count distinct clients per registered domain
    dom_clients: dict[str, set[str]] = defaultdict(set)
    for a in alerts:
        dom = (a.domain or "").strip().lower().rstrip(".")
        if dom and a.client_ip:
            reg = registered_domain(dom) or dom
            dom_clients[reg].add(a.client_ip.strip().lower())
    dynamic_hubs = {d for d, cs in dom_clients.items() if len(cs) >= hub_thresh}
    all_hubs = hub_allow | dynamic_hubs

    # Disjoint-set union for connected components of correlated findings
    parent = {a.id: a.id for a in alerts}
    link_reasons: dict[int, list[str]] = defaultdict(list)

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: int, y: int) -> None:
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx

    ordered = sorted(
        alerts,
        key=lambda a: (a.first_seen if a.first_seen.tzinfo else a.first_seen.replace(tzinfo=UTC)),
    )

    for i in range(len(ordered)):
        ai = ordered[i]
        ti = ai.first_seen if ai.first_seen.tzinfo else ai.first_seen.replace(tzinfo=UTC)
        ci = (ai.client_ip or "").strip().lower()
        di = (ai.domain or "").strip().lower().rstrip(".")
        ri = registered_domain(di) if di else ""
        for j in range(i + 1, len(ordered)):
            aj = ordered[j]
            tj = aj.first_seen if aj.first_seen.tzinfo else aj.first_seen.replace(tzinfo=UTC)
            if abs((tj - ti).total_seconds()) > window_s:
                continue
            cj = (aj.client_ip or "").strip().lower()
            dj = (aj.domain or "").strip().lower().rstrip(".")
            rj = registered_domain(dj) if dj else ""

            score = 0.0
            why: list[str] = []
            if ci and cj and ci == cj and ci not in all_hubs:
                score += w_client
                why.append(f"shared client {ci} (+{w_client})")
            if di and dj and di == dj and di not in all_hubs and ri not in all_hubs:
                score += w_dom
                why.append(f"shared domain {di} (+{w_dom})")
            elif ri and rj and ri == rj and ri not in all_hubs:
                score += w_etld
                why.append(f"shared eTLD+1 {ri} (+{w_etld})")

            if score >= min_link:
                union(ai.id, aj.id)
                reason_txt = f"Linked #{ai.id} & #{aj.id} (score={score:.1f}): " + ", ".join(why)
                link_reasons[find(ai.id)].append(reason_txt)

    groups: dict[int, list[Alert]] = defaultdict(list)
    for a in ordered:
        groups[find(a.id)].append(a)

    incidents: list[dict[str, Any]] = []
    for root, members in groups.items():
        if len(members) < 2:
            # Keep singletons only if already high-severity; multi-stage chains always grouped
            if members[0].severity < 70:
                continue
        detectors = {m.detector_id or m.detector for m in members}
        tids: set[str] = set()
        for m in members:
            det_id = m.detector_id or m.detector
            if m.mitre_technique:
                tids.add(m.mitre_technique)
            tids.update(mmap.get(det_id, []))

        max_sev = max(m.severity for m in members)
        reasons = list(dict.fromkeys(link_reasons.get(root, [])))[:20]
        # Corroboration escalation: low-severity beaconing becomes high when paired with others
        if len(detectors) >= esc_min_det and "c2_beaconing" in detectors and max_sev < bcn_esc_sev:
            max_sev = bcn_esc_sev
            reasons.append(
                f"Severity escalated to {bcn_esc_sev}: beaconing corroborated by "
                f"{sorted(detectors)}"
            )

        def _stage_order(al: Alert) -> tuple[int, datetime]:
            det_id = al.detector_id or al.detector
            al_tids = ([al.mitre_technique] if al.mitre_technique else []) + mmap.get(det_id, [])
            order = min(
                (int(pinned_techs.get(t, {}).get("kill_chain_order", 9)) for t in al_tids),
                default=9,
            )
            ts = al.first_seen if al.first_seen.tzinfo else al.first_seen.replace(tzinfo=UTC)
            return (order, ts)

        timeline_members = sorted(members, key=_stage_order)
        entities = sorted(
            {
                *(m.client_ip for m in members if m.client_ip),
                *(m.domain for m in members if m.domain),
            }
        )
        first_seen = min(
            m.first_seen if m.first_seen.tzinfo else m.first_seen.replace(tzinfo=UTC)
            for m in members
        )
        last_seen = max(
            m.last_seen if m.last_seen.tzinfo else m.last_seen.replace(tzinfo=UTC) for m in members
        )
        primary_client = next((m.client_ip for m in members if m.client_ip), None)
        incidents.append(
            {
                "title": (
                    f"Correlated chain ({len(members)} finding(s)) on "
                    f"{primary_client or 'unknown'}"
                ),
                "severity": max_sev,
                "confidence": round(min(0.98, 0.6 + 0.1 * len(detectors)), 2),
                "primary_client": primary_client,
                "entities": entities,
                "finding_ids": [m.id for m in timeline_members],
                "mitre_techniques": sorted(tids),
                "reasons": reasons or [f"High-severity finding #{members[0].id}"],
                "timeline": [
                    {
                        "alert_id": m.id,
                        "detector": m.detector_id or m.detector,
                        "severity": m.severity,
                        "title": m.title,
                        "timestamp": (
                            m.first_seen
                            if m.first_seen.tzinfo
                            else m.first_seen.replace(tzinfo=UTC)
                        ).isoformat(),
                    }
                    for m in timeline_members
                ],
                "first_seen": first_seen,
                "last_seen": last_seen,
            }
        )
    return incidents


async def run_correlation_job(
    session: AsyncSession,
    *,
    config_path: str = "correlation_rules.yaml",
    mitre_map_path: str = "mitre_map.yaml",
) -> list[Incident]:
    """Correlate open alerts into Incident records (idempotent refresh)."""
    alerts = (
        (await session.execute(select(Alert).order_by(Alert.first_seen.asc()).limit(1000)))
        .scalars()
        .all()
    )
    cfg = load_correlation_config(config_path)
    mmap = load_mitre_map(mitre_map_path)
    specs = correlate_alerts_in_memory(list(alerts), config=cfg, mitre_map=mmap)

    created: list[Incident] = []
    for sp in specs:
        existing_rows = (
            (
                await session.execute(
                    select(Incident).where(
                        Incident.primary_client == sp["primary_client"],
                        Incident.status == "open",
                    )
                )
            )
            .scalars()
            .all()
        )
        match = next(
            (inc for inc in existing_rows if set(inc.finding_ids or []) == set(sp["finding_ids"])),
            None,
        )
        if match is not None:
            match.severity = sp["severity"]
            match.updated_at = datetime.now(UTC)
            created.append(match)
            continue
        inc = Incident(
            title=sp["title"],
            status="open",
            severity=sp["severity"],
            confidence=sp["confidence"],
            primary_client=sp["primary_client"],
            entities=sp["entities"],
            finding_ids=sp["finding_ids"],
            mitre_techniques=sp["mitre_techniques"],
            reasons=sp["reasons"],
            timeline=sp["timeline"],
            first_seen=sp["first_seen"],
            last_seen=sp["last_seen"],
        )
        session.add(inc)
        created.append(inc)
    await session.commit()
    return created
