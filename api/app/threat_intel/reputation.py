"""Unified explainable domain reputation scoring (0-100, non-probabilistic risk index)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.scoring import shannon_entropy
from app.models.alert import Alert
from app.models.dns_event import DnsEvent
from app.models.lists import BlocklistEntry
from app.models.threat_intel import EnrichmentCache, ReputationRecord, WatchlistIoc

DEFAULT_WEIGHTS: dict[str, float] = {
    "feed_hit": 35.0,
    "watchlist_hit": 40.0,
    "domain_age_nrd": 20.0,
    "entropy_dga": 15.0,
    "tld_risk": 10.0,
    "nxdomain_ratio": 10.0,
    "prior_alerts": 20.0,
    "virustotal": 30.0,
    "asn_risk": 10.0,
}

DEFAULT_SUSPICIOUS_TLDS = frozenset(
    {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "rest", "country"}
)


def load_reputation_config(config_path: str = "reputation_weights.yaml") -> dict[str, Any]:
    """Load YAML reputation weights safely, falling back to built-in defaults."""
    p = Path(config_path)
    if p.exists():
        try:
            loaded = yaml.safe_load(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
        except (OSError, yaml.YAMLError):
            pass
    return {
        "weights": dict(DEFAULT_WEIGHTS),
        "suspicious_tlds": sorted(DEFAULT_SUSPICIOUS_TLDS),
        "thresholds": {"nrd_days": 30, "high_entropy": 3.6, "high_nxdomain_ratio": 0.4},
    }


def _extract_tld(domain: str) -> str:
    parts = [p for p in domain.strip(".").lower().split(".") if p]
    return parts[-1] if parts else ""


def score_from_signals(
    *,
    domain: str,
    feed_hit: bool | None,
    watchlist_hit: bool | None,
    domain_age_days: int | None,
    entropy: float,
    nxdomain_ratio: float | None,
    prior_alert_count: int,
    vt_malicious: int | None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute explainable 0-100 risk score and per-signal breakdown.

    Unknown signals (`None`) are explicitly marked `"unknown"` and excluded from
    confidence coverage — never treated as safe (0).
    """
    cfg = config or load_reputation_config()
    weights: dict[str, float] = {**DEFAULT_WEIGHTS, **(cfg.get("weights") or {})}
    sus_tlds = {str(t).lower() for t in (cfg.get("suspicious_tlds") or DEFAULT_SUSPICIOUS_TLDS)}
    thresholds = cfg.get("thresholds") or {}
    nrd_days = int(thresholds.get("nrd_days", 30))
    high_ent = float(thresholds.get("high_entropy", 3.6))
    high_nx = float(thresholds.get("high_nxdomain_ratio", 0.4))

    signals: list[dict[str, Any]] = []

    def add_signal(name: str, value: Any, raw_risk: float | None, note: str) -> None:
        w = float(weights.get(name, 0.0))
        if raw_risk is None:
            signals.append(
                {
                    "signal": name,
                    "status": "unknown",
                    "value": value,
                    "weight": w,
                    "contribution": 0.0,
                    "note": note,
                }
            )
            return
        clamped = max(0.0, min(1.0, raw_risk))
        signals.append(
            {
                "signal": name,
                "status": "known",
                "value": value,
                "weight": w,
                "contribution": round(clamped * w, 2),
                "note": note,
            }
        )

    add_signal(
        "feed_hit",
        feed_hit,
        (1.0 if feed_hit else 0.0) if feed_hit is not None else None,
        "Abuse feed / blocklist match",
    )
    add_signal(
        "watchlist_hit",
        watchlist_hit,
        (1.0 if watchlist_hit else 0.0) if watchlist_hit is not None else None,
        "Analyst IOC watchlist match",
    )
    if domain_age_days is None:
        add_signal("domain_age_nrd", None, None, "RDAP domain age unavailable (unknown, not safe)")
    else:
        nrd_risk = 1.0 if domain_age_days <= nrd_days else (0.3 if domain_age_days <= 90 else 0.0)
        add_signal(
            "domain_age_nrd",
            f"{domain_age_days}d",
            nrd_risk,
            f"Newly registered threshold: {nrd_days}d",
        )

    ent_risk = 0.0 if entropy < 3.0 else min(1.0, (entropy - 3.0) / max(0.5, high_ent - 2.6))
    add_signal("entropy_dga", round(entropy, 3), ent_risk, f"Label entropy (high >= {high_ent})")

    tld = _extract_tld(domain)
    add_signal("tld_risk", tld, 1.0 if tld in sus_tlds else 0.0, "TLD risk heuristic")

    if nxdomain_ratio is None:
        add_signal("nxdomain_ratio", None, None, "No query history yet (unknown)")
    else:
        nx_risk = min(1.0, nxdomain_ratio / max(0.1, high_nx))
        add_signal("nxdomain_ratio", round(nxdomain_ratio, 3), nx_risk, "Historical NXDOMAIN share")

    alert_risk = min(1.0, prior_alert_count / 3.0) if prior_alert_count > 0 else 0.0
    add_signal("prior_alerts", prior_alert_count, alert_risk, "Prior detector alerts on domain")

    if vt_malicious is None:
        add_signal(
            "virustotal", None, None, "Optional VirusTotal lookup not performed (unknown, not safe)"
        )
    else:
        vt_risk = min(1.0, vt_malicious / 5.0)
        add_signal("virustotal", vt_malicious, vt_risk, "VirusTotal malicious engine count")

    known_count = sum(1 for s in signals if s["status"] == "known")
    total_count = len(signals)
    confidence = round(known_count / total_count, 2) if total_count else 0.0
    total_score = int(round(min(100.0, sum(float(s["contribution"]) for s in signals))))
    freshness = "fresh" if known_count >= 5 else "partial"

    return {
        "domain": domain,
        "score": total_score,
        "confidence": confidence,
        "freshness": freshness,
        "is_probability": False,
        "breakdown": signals,
    }


async def compute_domain_reputation(
    session: AsyncSession, domain: str, *, config_path: str = "reputation_weights.yaml"
) -> dict[str, Any]:
    """Gather stored signals from DB/cache and compute + persist domain reputation."""
    norm = domain.strip().lower().rstrip(".")
    cfg = load_reputation_config(config_path)

    feed_hit = (
        await session.execute(
            select(BlocklistEntry.id).where(BlocklistEntry.domain == norm).limit(1)
        )
    ).scalar_one_or_none() is not None
    watch_hit = (
        await session.execute(
            select(WatchlistIoc.id)
            .where(WatchlistIoc.enabled.is_(True), WatchlistIoc.value == norm)
            .limit(1)
        )
    ).scalar_one_or_none() is not None

    rdap_row = (
        await session.execute(
            select(EnrichmentCache).where(
                EnrichmentCache.provider == "rdap",
                EnrichmentCache.subject_type == "domain",
                EnrichmentCache.subject == norm,
            )
        )
    ).scalar_one_or_none()
    age_days: int | None = None
    if rdap_row and rdap_row.is_hit and isinstance(rdap_row.data, dict):
        raw_age = rdap_row.data.get("domain_age_days")
        if isinstance(raw_age, int):
            age_days = raw_age

    vt_row = (
        await session.execute(
            select(EnrichmentCache).where(
                EnrichmentCache.provider == "virustotal",
                EnrichmentCache.subject_type == "domain",
                EnrichmentCache.subject == norm,
            )
        )
    ).scalar_one_or_none()
    vt_mal: int | None = None
    if vt_row and not vt_row.is_negative and isinstance(vt_row.data, dict):
        raw_mal = vt_row.data.get("malicious")
        if isinstance(raw_mal, int):
            vt_mal = raw_mal

    total_ev = int(
        (
            await session.execute(
                select(func.count(DnsEvent.id)).where(DnsEvent.qname_norm == norm)
            )
        ).scalar_one()
        or 0
    )
    nx_ev = int(
        (
            await session.execute(
                select(func.count(DnsEvent.id)).where(
                    DnsEvent.qname_norm == norm, DnsEvent.rcode == "NXDOMAIN"
                )
            )
        ).scalar_one()
        or 0
    )
    nx_ratio = (nx_ev / total_ev) if total_ev > 0 else None

    alert_cnt = int(
        (
            await session.execute(select(func.count(Alert.id)).where(Alert.domain == norm))
        ).scalar_one()
        or 0
    )

    label = norm.split(".")[0] if norm else ""
    result = score_from_signals(
        domain=norm,
        feed_hit=feed_hit,
        watchlist_hit=watch_hit,
        domain_age_days=age_days,
        entropy=shannon_entropy(label),
        nxdomain_ratio=nx_ratio,
        prior_alert_count=alert_cnt,
        vt_malicious=vt_mal,
        config=cfg,
    )
    result["computed_at"] = datetime.now(UTC).isoformat()

    existing = (
        await session.execute(select(ReputationRecord).where(ReputationRecord.domain == norm))
    ).scalar_one_or_none()
    if existing is None:
        session.add(
            ReputationRecord(
                domain=norm,
                score=result["score"],
                confidence=result["confidence"],
                freshness=result["freshness"],
                breakdown=result["breakdown"],
                computed_at=datetime.now(UTC),
            )
        )
    else:
        existing.score = result["score"]
        existing.confidence = result["confidence"]
        existing.freshness = result["freshness"]
        existing.breakdown = result["breakdown"]
        existing.computed_at = datetime.now(UTC)
    await session.commit()
    return result
