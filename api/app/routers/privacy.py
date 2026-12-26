"""Phase 11 privacy controls: per-class retention dry-run, GDPR export/delete & key rotation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.provider import decrypt_secret
from app.auth.audit import append_audit_entry
from app.auth.rbac import require_permission
from app.core.config import Settings
from app.core.security import encrypt_secret
from app.db.session import get_db
from app.models.ai import AiAuditLog, AiConfig
from app.models.alert import Alert
from app.models.auth import AuditLogEntry, User
from app.models.device import Device
from app.models.dns_event import DnsEvent
from app.models.investigation import AnalystNote, Incident, PassiveDnsRecord
from app.models.response import NotificationChannel, NotificationDelivery
from app.models.rollup import DnsRollup1h

router = APIRouter(prefix="/api/v1/privacy", tags=["privacy"])


class RetentionPolicyRequest(BaseModel):
    """Per-data-class retention windows (days)."""

    events_days: int = Field(default=30, ge=1, le=3650)
    rollups_days: int = Field(default=180, ge=1, le=3650)
    passive_dns_days: int = Field(default=365, ge=1, le=3650)
    alerts_days: int = Field(default=90, ge=1, le=3650)
    incidents_days: int = Field(default=180, ge=1, le=3650)
    profiles_days: int = Field(default=90, ge=1, le=3650)
    audit_days: int = Field(default=365, ge=7, le=3650)
    ai_logs_days: int = Field(default=30, ge=1, le=3650)
    notification_logs_days: int = Field(default=30, ge=1, le=3650)


class KeyRotationRequest(BaseModel):
    """Envelope encryption key rotation request."""

    old_key: str = Field(min_length=1, max_length=512)
    new_key: str = Field(min_length=16, max_length=512)


@router.post("/retention/dry-run")
async def retention_dry_run(
    policy: RetentionPolicyRequest,
    actor: dict[str, Any] = Depends(require_permission("privacy:manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Preview exact row counts eligible for deletion per data class without deleting."""
    now = datetime.now(UTC)
    checks: list[tuple[str, Any, Any, int]] = [
        ("dns_events", DnsEvent.id, DnsEvent.timestamp, policy.events_days),
        ("rollups_1h", DnsRollup1h.id, DnsRollup1h.bucket_start, policy.rollups_days),
        ("passive_dns", PassiveDnsRecord.id, PassiveDnsRecord.last_seen, policy.passive_dns_days),
        ("alerts", Alert.id, Alert.last_seen, policy.alerts_days),
        ("incidents", Incident.id, Incident.created_at, policy.incidents_days),
        ("devices", Device.id, Device.last_seen, policy.profiles_days),
        ("audit_logs", AuditLogEntry.id, AuditLogEntry.created_at, policy.audit_days),
        ("ai_logs", AiAuditLog.id, AiAuditLog.created_at, policy.ai_logs_days),
        (
            "notification_logs",
            NotificationDelivery.id,
            NotificationDelivery.created_at,
            policy.notification_logs_days,
        ),
    ]
    report: dict[str, int] = {}
    for label, col_id, col_ts, days in checks:
        cutoff = now - timedelta(days=days)
        cnt = int(
            (await db.execute(select(func.count(col_id)).where(col_ts < cutoff))).scalar_one() or 0
        )
        report[label] = cnt
    return {"dry_run": True, "would_delete": report, "total_rows": sum(report.values())}


@router.get("/subject/export")
async def export_subject_data(
    client_ip: str = Query(min_length=3, max_length=128),
    actor: dict[str, Any] = Depends(require_permission("privacy:manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """GDPR subject-access export across events, alerts, incidents, and device profiles."""
    ip = client_ip.strip()
    events = (
        (await db.execute(select(DnsEvent).where(DnsEvent.client_ip == ip).limit(1000)))
        .scalars()
        .all()
    )
    alerts = (
        (await db.execute(select(Alert).where(Alert.client_ip == ip).limit(500))).scalars().all()
    )
    incidents = (
        (await db.execute(select(Incident).where(Incident.primary_client == ip).limit(200)))
        .scalars()
        .all()
    )
    devices = (
        (await db.execute(select(Device).where(Device.device_key == ip).limit(10))).scalars().all()
    )
    await append_audit_entry(
        db,
        action="privacy.subject_export",
        actor_id=actor["user_id"],
        actor_username=actor["username"],
        actor_role=actor["role"],
        resource=f"subject:{ip}",
        outcome="allow",
        details={"events": len(events), "alerts": len(alerts)},
    )
    return {
        "subject": ip,
        "events": [
            {"event_id": e.event_id, "qname_norm": e.qname_norm, "qtype": e.qtype} for e in events
        ],
        "alerts": [{"id": a.id, "detector": a.detector, "title": a.title} for a in alerts],
        "incidents": [{"id": i.id, "title": i.title, "severity": i.severity} for i in incidents],
        "devices": [{"id": d.id, "device_key": d.device_key} for d in devices],
    }


@router.delete("/subject")
async def delete_subject_data(
    client_ip: str = Query(min_length=3, max_length=128),
    actor: dict[str, Any] = Depends(require_permission("privacy:manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Cascading GDPR subject deletion across events, alerts, incidents, notes & devices."""
    ip = client_ip.strip()
    inc_ids = (
        (await db.execute(select(Incident.id).where(Incident.primary_client == ip))).scalars().all()
    )
    deleted: dict[str, int] = {}
    if inc_ids:
        r_notes = await db.execute(
            delete(AnalystNote).where(AnalystNote.target_id.in_([str(i) for i in inc_ids]))
        )
        deleted["analyst_notes"] = int(r_notes.rowcount or 0)  # type: ignore[attr-defined]
    else:
        deleted["analyst_notes"] = 0

    for name, stmt in [
        ("dns_events", delete(DnsEvent).where(DnsEvent.client_ip == ip)),
        ("alerts", delete(Alert).where(Alert.client_ip == ip)),
        ("incidents", delete(Incident).where(Incident.primary_client == ip)),
        ("devices", delete(Device).where(Device.device_key == ip)),
        ("ai_audit_logs", delete(AiAuditLog).where(AiAuditLog.user_label == ip)),
    ]:
        res = await db.execute(stmt)
        deleted[name] = int(res.rowcount or 0)  # type: ignore[attr-defined]

    await db.commit()
    await append_audit_entry(
        db,
        action="privacy.subject_delete",
        actor_id=actor["user_id"],
        actor_username=actor["username"],
        actor_role=actor["role"],
        resource=f"subject:{ip}",
        outcome="allow",
        details=deleted,
    )
    return {"subject": ip, "deleted": deleted}


@router.post("/keys/rotate")
async def rotate_encryption_key(
    payload: KeyRotationRequest,
    request: Request,
    actor: dict[str, Any] = Depends(require_permission("privacy:manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Re-encrypt stored secrets (notification channels, AI API keys, TOTP secrets)."""
    rotated = {"notification_channels": 0, "ai_config": 0, "user_totp": 0}
    try:
        channels = (await db.execute(select(NotificationChannel))).scalars().all()
        for ch in channels:
            if ch.secret_encrypted:
                plain = decrypt_secret(ch.secret_encrypted, payload.old_key)
                ch.secret_encrypted = encrypt_secret(plain, payload.new_key)
                rotated["notification_channels"] += 1

        ai_cfgs = (await db.execute(select(AiConfig))).scalars().all()
        for cfg in ai_cfgs:
            if cfg.api_key_encrypted:
                plain = decrypt_secret(cfg.api_key_encrypted, payload.old_key)
                cfg.api_key_encrypted = encrypt_secret(plain, payload.new_key)
                rotated["ai_config"] += 1

        users = (await db.execute(select(User))).scalars().all()
        for u in users:
            if u.totp_secret_encrypted:
                plain = decrypt_secret(u.totp_secret_encrypted, payload.old_key)
                u.totp_secret_encrypted = encrypt_secret(plain, payload.new_key)
                rotated["user_totp"] += 1
    except Exception as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Key rotation failed: verify old_key matches existing ciphertext",
        ) from exc

    await db.commit()
    settings: Settings = request.app.state.settings
    settings.notification_encryption_key = payload.new_key
    await append_audit_entry(
        db,
        action="privacy.key_rotate",
        actor_id=actor["user_id"],
        actor_username=actor["username"],
        actor_role=actor["role"],
        resource="envelope_key",
        outcome="allow",
        details=rotated,
    )
    return {"status": "rotated", "counts": rotated}
