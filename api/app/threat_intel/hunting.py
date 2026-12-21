"""ReDoS-safe IOC matching, retroactive hunting, STIX 2.1 import & TAXII 2.1 client."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.dns_event import DnsEvent
from app.models.threat_intel import HuntJob, WatchlistIoc
from app.threat_intel.ssrf import safe_fetch_bytes


def match_ioc(
    ioc_type: str,
    ioc_value: str,
    *,
    domain: str = "",
    client_ip: str = "",
    answers: list[Any] | None = None,
) -> bool:
    """Match an IOC using linear-time / ReDoS-safe rules (no user regex in Python `re`)."""
    val = ioc_value.strip().lower().rstrip(".")
    dom = domain.strip().lower().rstrip(".")
    kind = ioc_type.strip().lower()

    if kind == "domain":
        return bool(dom and (dom == val or dom.endswith(f".{val}")))
    if kind == "wildcard":
        prefix = val.lstrip("*.")
        return bool(dom and prefix and (dom == prefix or dom.endswith(f".{prefix}")))
    if kind == "glob":
        # Safe glob (capped length, no catastrophic backtracking)
        if len(val) > 128:
            return False
        return bool(dom and fnmatch.fnmatchcase(dom, val))

    # IP / CIDR checks against client_ip and resolved A/AAAA answers
    candidate_ips: list[str] = []
    if client_ip:
        candidate_ips.append(client_ip.strip())
    for ans in answers or []:
        if isinstance(ans, dict) and str(ans.get("rtype", "")).upper() in ("A", "AAAA"):
            candidate_ips.append(str(ans.get("value", "")).strip())
        elif isinstance(ans, str):
            candidate_ips.append(ans.strip())

    if kind == "ip":
        return val in {ip.lower() for ip in candidate_ips}
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError:
            return False
        for ip_s in candidate_ips:
            try:
                if ipaddress.ip_address(ip_s) in net:
                    return True
            except ValueError:
                continue
    return False


async def run_retroactive_hunt(
    session: AsyncSession,
    *,
    ioc_type: str,
    ioc_value: str,
    ioc_id: int | None = None,
    lookback_days: int = 7,
    max_window_days: int = 30,
    batch_size: int = 500,
) -> HuntJob:
    """Scan stored DNS events (time-pruned for partitioning) and raise alert on hits."""
    clamped_days = max(1, min(lookback_days, max_window_days))
    since = datetime.now(UTC) - timedelta(days=clamped_days)

    job = HuntJob(
        ioc_id=ioc_id,
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        status="running",
        lookback_days=clamped_days,
    )
    session.add(job)
    await session.flush()

    matched_clients: set[str] = set()
    evidence_ids: list[str] = []
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    scanned = 0
    hits = 0

    try:
        offset = 0
        while True:
            rows = (
                (
                    await session.execute(
                        select(DnsEvent)
                        .where(DnsEvent.timestamp >= since)
                        .order_by(DnsEvent.timestamp.asc())
                        .offset(offset)
                        .limit(batch_size)
                    )
                )
                .scalars()
                .all()
            )
            if not rows:
                break
            for ev in rows:
                scanned += 1
                if match_ioc(
                    ioc_type,
                    ioc_value,
                    domain=ev.qname_norm or ev.qname,
                    client_ip=ev.client_ip,
                    answers=ev.answers,
                ):
                    hits += 1
                    matched_clients.add(ev.client_ip)
                    if len(evidence_ids) < 25:
                        evidence_ids.append(ev.event_id)
                    ts = ev.timestamp if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=UTC)
                    first_seen = ts if first_seen is None else min(first_seen, ts)
                    last_seen = ts if last_seen is None else max(last_seen, ts)
            offset += len(rows)
            if len(rows) < batch_size:
                break

        job.scanned_events = scanned
        job.hit_count = hits
        job.first_seen = first_seen
        job.last_seen = last_seen
        job.matched_clients = sorted(matched_clients)[:50]
        job.evidence_event_ids = evidence_ids
        job.status = "completed"
        job.completed_at = datetime.now(UTC)

        if hits > 0:
            session.add(
                Alert(
                    detector="ioc_retroactive_hunt",
                    detector_id="ioc_retroactive_hunt",
                    severity=82,
                    confidence=0.95,
                    status="new",
                    title=f"Retroactive IOC hit: {ioc_value} ({hits} event(s))",
                    client_ip=sorted(matched_clients)[0] if matched_clients else None,
                    domain=ioc_value if ioc_type in ("domain", "wildcard", "glob") else None,
                    reasons=[
                        f"IOC ({ioc_type}={ioc_value}) matched {hits} stored DNS event(s) across "
                        f"{len(matched_clients)} client(s) in the last {clamped_days} day(s)."
                    ],
                    features={
                        "hunt_job_id": job.id,
                        "ioc_type": ioc_type,
                        "ioc_value": ioc_value,
                        "scanned_events": scanned,
                        "hit_count": hits,
                        "matched_clients": sorted(matched_clients)[:20],
                    },
                    evidence_event_ids=evidence_ids,
                    dedup_key=f"ioc_hunt:{ioc_type}:{ioc_value}",
                    mitre_technique="T1071.004",
                )
            )
    except Exception as exc:
        job.status = "failed"
        job.error = f"{type(exc).__name__}: {exc}"[:400]
        job.completed_at = datetime.now(UTC)

    await session.commit()
    await session.refresh(job)
    return job


def parse_stix_pattern(pattern: str) -> tuple[str, str] | None:
    """Parse safe STIX 2.1 indicator patterns (domain-name, ipv4-addr, ipv6-addr)."""
    s = pattern.strip()
    if not (s.startswith("[") and s.endswith("]")):
        return None
    inner = s[1:-1].strip()
    for prefix, ioc_type in (
        ("domain-name:value = ", "domain"),
        ("ipv4-addr:value = ", "ip"),
        ("ipv6-addr:value = ", "ip"),
    ):
        if inner.startswith(prefix):
            raw_val = inner[len(prefix) :].strip().strip("'\"")
            if raw_val:
                return ioc_type, raw_val.lower()
    return None


async def import_stix_bundle(
    session: AsyncSession, bundle: dict[str, Any], *, source: str = "stix"
) -> dict[str, Any]:
    """Import supported STIX 2.1 indicator objects into WatchlistIoc, reporting skipped ones."""
    objects = bundle.get("objects") or []
    imported = 0
    skipped: list[str] = []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "")
        parsed = parse_stix_pattern(pattern)
        if parsed is None:
            skipped.append(pattern[:120] or "<empty>")
            continue
        ioc_type, value = parsed
        existing = (
            await session.execute(
                select(WatchlistIoc.id).where(
                    WatchlistIoc.ioc_type == ioc_type, WatchlistIoc.value == value
                )
            )
        ).scalar_one_or_none()
        if existing is None:
            session.add(
                WatchlistIoc(
                    ioc_type=ioc_type,
                    value=value,
                    source=source,
                    tags=list(obj.get("indicator_types") or ["stix"])[:10],
                    notes=str(obj.get("name") or obj.get("description") or "")[:300] or None,
                    enabled=True,
                )
            )
            imported += 1
    await session.commit()
    return {"imported": imported, "skipped_count": len(skipped), "skipped_patterns": skipped[:20]}


async def poll_taxii_collection(
    session: AsyncSession,
    collection_url: str,
    *,
    headers: dict[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Fetch a TAXII 2.1 collection objects endpoint safely (SSRF-guarded) and import STIX."""
    req_headers = {"Accept": "application/taxii+json;version=2.1", **(headers or {})}
    raw = await safe_fetch_bytes(
        collection_url,
        headers=req_headers,
        timeout_s=timeout_s,
        max_bytes=5_000_000,
        transport=transport,
    )
    payload = json.loads(raw.decode("utf-8"))
    if isinstance(payload, dict) and "objects" in payload:
        return await import_stix_bundle(session, payload, source="taxii")
    return {"imported": 0, "skipped_count": 0, "skipped_patterns": []}
