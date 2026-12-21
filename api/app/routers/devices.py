"""Device behavioral profile, diff, reset, privacy-delete, and backfill API endpoints."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.behavioral.profiler import backfill_profiles_from_events, compute_device_diff
from app.db.session import get_db
from app.models.alert import Alert
from app.models.device import Device
from app.models.dns_event import DnsEvent

router = APIRouter(prefix="/api/v1/devices", tags=["devices"])


def _serialize_device(d: Device, alert_count: int = 0) -> dict[str, Any]:
    return {
        "id": d.id,
        "device_key": d.device_key,
        "identity_source": d.identity_source,
        "display_name": d.display_name,
        "peer_group": d.peer_group,
        "is_pseudonymized": d.is_pseudonymized,
        "is_forwarder": d.is_forwarder,
        "profile_status": d.profile_status,
        "event_count": d.event_count,
        "nxdomain_count": d.nxdomain_count,
        "first_seen": d.first_seen.isoformat(),
        "last_seen": d.last_seen.isoformat(),
        "active_hours": d.active_hours or {},
        "qtype_counts": d.qtype_counts or {},
        "tld_counts": d.tld_counts or {},
        "domain_counts": d.domain_counts or {},
        "baseline_hourly_volume": d.baseline_hourly_volume or {},
        "expected_behaviors": d.expected_behaviors or [],
        "reset_count": d.reset_count,
        "alert_count": alert_count,
    }


@router.get("")
async def list_devices(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List all profiled devices with alert counts and profile state."""
    devices = (await db.execute(select(Device).order_by(Device.last_seen.desc()))).scalars().all()
    alert_rows = (
        await db.execute(
            select(Alert.client_ip, func.count(Alert.id))
            .where(Alert.client_ip.is_not(None))
            .group_by(Alert.client_ip)
        )
    ).all()
    alert_map = {str(ip): int(cnt) for ip, cnt in alert_rows}
    return [_serialize_device(d, alert_map.get(d.device_key, 0)) for d in devices]


@router.post("/backfill")
async def trigger_backfill(
    lookback_days: int = Query(default=7, ge=1, le=90),
    db: AsyncSession = Depends(get_db),
) -> dict[str, int]:
    """Backfill device behavioral profiles from stored dns_events."""
    processed = await backfill_profiles_from_events(db, lookback_days=lookback_days)
    return {"processed_events": processed}


@router.get("/{device_key}")
async def get_device(device_key: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Get full behavioral profile for a single device."""
    device = (
        await db.execute(select(Device).where(Device.device_key == device_key))
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    alert_cnt = int(
        (
            await db.execute(select(func.count(Alert.id)).where(Alert.client_ip == device_key))
        ).scalar_one()
        or 0
    )
    return _serialize_device(device, alert_cnt)


@router.get("/{device_key}/diff")
async def get_device_diff(
    device_key: str,
    window_hours: int = Query(default=24, ge=1, le=168),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Compute 'what changed' diff for a device over the given window."""
    device = (
        await db.execute(select(Device).where(Device.device_key == device_key))
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    since = datetime.now(UTC) - timedelta(hours=window_hours)
    recent = (
        (
            await db.execute(
                select(DnsEvent)
                .where(DnsEvent.client_ip == device_key, DnsEvent.timestamp >= since)
                .limit(1000)
            )
        )
        .scalars()
        .all()
    )
    return compute_device_diff(device, list(recent))


@router.patch("/{device_key}")
async def update_device_metadata(
    device_key: str,
    payload: dict[str, str],
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Rename device display_name or update peer_group."""
    device = (
        await db.execute(select(Device).where(Device.device_key == device_key))
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    if "display_name" in payload:
        device.display_name = payload["display_name"][:120]
    if "peer_group" in payload:
        device.peer_group = payload["peer_group"][:64]
    await db.commit()
    await db.refresh(device)
    return _serialize_device(device)


@router.post("/{device_key}/reset")
async def reset_device_profile(
    device_key: str,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Reset a device profile back to learning state (baseline poisoning recovery)."""
    device = (
        await db.execute(select(Device).where(Device.device_key == device_key))
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    device.profile_status = "learning"
    device.event_count = 0
    device.nxdomain_count = 0
    device.learning_started_at = datetime.now(UTC)
    device.active_hours = {}
    device.qtype_counts = {}
    device.tld_counts = {}
    device.domain_counts = {}
    device.seen_domain_bloom = ""
    device.baseline_hourly_volume = {"ewma": 0.0, "mad": 0.0}
    device.reset_count += 1
    await db.commit()
    await db.refresh(device)
    return _serialize_device(device)


@router.post("/{device_key}/expected")
async def mark_behavior_expected(
    device_key: str,
    payload: dict[str, str],
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Record an analyst-approved expected behavior with an audit note."""
    device = (
        await db.execute(select(Device).where(Device.device_key == device_key))
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    behaviors = list(device.expected_behaviors or [])
    behaviors.append(
        {
            "domain": payload.get("domain", ""),
            "note": payload.get("note", "Approved by analyst"),
            "approved_by": payload.get("approved_by", "analyst"),
            "approved_at": datetime.now(UTC).isoformat(),
        }
    )
    device.expected_behaviors = behaviors
    await db.commit()
    await db.refresh(device)
    return _serialize_device(device)


@router.delete("/{device_key}")
async def delete_device_profile(
    device_key: str,
    cascade: bool = Query(default=True),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Delete a device profile (privacy right-to-delete), optionally cascading to events/alerts."""
    device = (
        await db.execute(select(Device).where(Device.device_key == device_key))
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    deleted_events = 0
    scrubbed_alerts = 0
    if cascade:
        ev_rows = (
            (await db.execute(select(DnsEvent).where(DnsEvent.client_ip == device_key)))
            .scalars()
            .all()
        )
        deleted_events = len(ev_rows)
        for ev in ev_rows:
            await db.delete(ev)

        alert_rows = (
            (await db.execute(select(Alert).where(Alert.client_ip == device_key))).scalars().all()
        )
        scrubbed_alerts = len(alert_rows)
        for al in alert_rows:
            al.client_ip = "[deleted]"
            al.evidence_event_ids = []

    await db.delete(device)
    await db.commit()
    return {
        "deleted_device": device_key,
        "deleted_events": deleted_events,
        "scrubbed_alerts": scrubbed_alerts,
    }
