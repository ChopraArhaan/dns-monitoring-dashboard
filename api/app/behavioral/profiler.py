"""Per-device behavioral profiler, drift decay, diffing, and backfill job."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavioral.bloom import CompactBloomFilter, resolve_device_identity
from app.detection.psl import registered_domain
from app.models.alert import Alert
from app.models.device import Device
from app.models.dns_event import DnsEvent

DEFAULT_LEARNING_MIN_EVENTS = 50
FORWARDER_UNIQUE_TLD_THRESHOLD = 150
STALE_DAYS = 14


def _extract_tld(domain: str) -> str:
    parts = [p for p in domain.strip(".").lower().split(".") if p]
    return parts[-1] if parts else "unknown"


def _hour_bucket_key(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return f"{ts.weekday()}:{ts.hour}"


async def update_device_profile(
    session: AsyncSession,
    *,
    event: dict[str, Any],
    learning_min_events: int = DEFAULT_LEARNING_MIN_EVENTS,
    pseudonymize_secret: str | None = None,
    has_high_sev_alert: bool = False,
) -> Device:
    """Update (or create) a Device behavioral profile for one event.

    Baseline poisoning protection: if `has_high_sev_alert` is True, the event is
    still counted in `last_seen` / `event_count`? No — it is excluded from updating
    normal domain/qtype/TLD baselines.
    """
    client_ip = str(event.get("client_ip") or "")
    device_key, id_src, is_pseudo = resolve_device_identity(
        client_ip=client_ip,
        mac=event.get("client_mac"),
        hostname=event.get("client_hostname"),
        pseudonymize_secret=pseudonymize_secret,
    )
    raw_ts = event.get("timestamp")
    ts = (
        raw_ts
        if isinstance(raw_ts, datetime)
        else (
            datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            if isinstance(raw_ts, str)
            else datetime.now(UTC)
        )
    )
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)

    device = (
        await session.execute(select(Device).where(Device.device_key == device_key))
    ).scalar_one_or_none()
    if device is None:
        device = Device(
            device_key=device_key,
            identity_source=id_src,
            is_pseudonymized=is_pseudo,
            profile_status="learning",
            first_seen=ts,
            last_seen=ts,
            learning_started_at=ts,
            active_hours={},
            qtype_counts={},
            tld_counts={},
            domain_counts={},
            seen_domain_bloom="",
            baseline_hourly_volume={"ewma": 0.0, "mad": 0.0},
            expected_behaviors=[],
        )
        session.add(device)
        await session.flush()

    device.last_seen = max(
        device.last_seen if device.last_seen.tzinfo else device.last_seen.replace(tzinfo=UTC),
        ts,
    )
    if has_high_sev_alert:
        # Baseline poisoning mitigation: do not teach active high-severity events as normal
        return device

    device.event_count += 1
    if str(event.get("rcode", "")).upper() == "NXDOMAIN":
        device.nxdomain_count += 1

    active_hours = dict(device.active_hours or {})
    hk = _hour_bucket_key(ts)
    active_hours[hk] = active_hours.get(hk, 0) + 1
    device.active_hours = active_hours

    qtype = str(event.get("qtype", "A")).upper()
    qtypes = dict(device.qtype_counts or {})
    qtypes[qtype] = qtypes.get(qtype, 0) + 1
    device.qtype_counts = qtypes

    domain = str(event.get("qname_norm") or event.get("qname") or "").strip(".").lower()
    if domain:
        tld = _extract_tld(domain)
        tlds = dict(device.tld_counts or {})
        tlds[tld] = tlds.get(tld, 0) + 1
        device.tld_counts = tlds

        if len(tlds) >= FORWARDER_UNIQUE_TLD_THRESHOLD:
            device.is_forwarder = True
            device.identity_source = "resolver_forwarder"

        reg = registered_domain(domain) or domain
        bloom = CompactBloomFilter.from_b64(device.seen_domain_bloom or "")
        bloom.add(reg)
        device.seen_domain_bloom = bloom.to_b64()

        doms = dict(device.domain_counts or {})
        doms[reg] = doms.get(reg, 0) + 1
        # Bound stored top domains to 200 per device
        if len(doms) > 200:
            top = dict(Counter(doms).most_common(180))
            doms = top
        device.domain_counts = doms

    # Update EWMA hourly volume baseline
    vol = dict(device.baseline_hourly_volume or {"ewma": 0.0, "mad": 0.0})
    obs = float(active_hours.get(hk, 1))
    prev_ewma = float(vol.get("ewma", obs))
    new_ewma = (0.15 * obs) + (0.85 * prev_ewma)
    new_mad = (0.15 * abs(obs - prev_ewma)) + (0.85 * float(vol.get("mad", 0.0)))
    vol["ewma"] = round(new_ewma, 3)
    vol["mad"] = round(new_mad, 3)
    device.baseline_hourly_volume = vol

    if device.profile_status == "learning" and device.event_count >= learning_min_events:
        device.profile_status = "ready"

    return device


def compute_device_diff(device: Device, recent_events: list[DnsEvent]) -> dict[str, Any]:
    """Compute 'what changed' diff comparing recent events against device baseline."""
    bloom = CompactBloomFilter.from_b64(device.seen_domain_bloom or "")
    known_qtypes = set((device.qtype_counts or {}).keys())
    known_tlds = set((device.tld_counts or {}).keys())
    known_domains = set((device.domain_counts or {}).keys())

    new_domains: set[str] = set()
    new_tlds: set[str] = set()
    new_qtypes: set[str] = set()
    for ev in recent_events:
        dom = (ev.qname_norm or ev.qname or "").strip(".").lower()
        if dom:
            reg = registered_domain(dom) or dom
            if reg not in known_domains and reg not in bloom:
                new_domains.add(reg)
            tld = _extract_tld(dom)
            if tld not in known_tlds:
                new_tlds.add(tld)
        if ev.qtype.upper() not in known_qtypes:
            new_qtypes.add(ev.qtype.upper())

    return {
        "device_key": device.device_key,
        "recent_event_count": len(recent_events),
        "new_domains": sorted(new_domains)[:50],
        "new_tlds": sorted(new_tlds),
        "new_qtypes": sorted(new_qtypes),
        "baseline_hourly_volume": device.baseline_hourly_volume,
    }


async def backfill_profiles_from_events(
    session: AsyncSession,
    *,
    lookback_days: int = 7,
    learning_min_events: int = DEFAULT_LEARNING_MIN_EVENTS,
) -> int:
    """Build or update device profiles from stored dns_events."""
    since = datetime.now(UTC) - timedelta(days=lookback_days)
    events = (
        (
            await session.execute(
                select(DnsEvent)
                .where(DnsEvent.timestamp >= since)
                .order_by(DnsEvent.timestamp.asc())
                .limit(10_000)
            )
        )
        .scalars()
        .all()
    )

    open_high_clients = set(
        (
            await session.execute(
                select(Alert.client_ip).where(
                    Alert.status.in_(["new", "investigating"]),
                    Alert.severity >= 80,
                    Alert.client_ip.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )

    for ev in events:
        await update_device_profile(
            session,
            event={
                "client_ip": ev.client_ip,
                "timestamp": ev.timestamp,
                "qname_norm": ev.qname_norm or ev.qname,
                "qtype": ev.qtype,
                "rcode": ev.rcode,
            },
            learning_min_events=learning_min_events,
            has_high_sev_alert=(ev.client_ip in open_high_clients),
        )
    await session.commit()
    return len(events)
