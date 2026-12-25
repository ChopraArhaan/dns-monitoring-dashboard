"""Phase 9 response API: channels, deliveries, blocklists, honeytokens, SIEM & reports."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import encrypt_secret, mask_last4, require_admin_token
from app.db.session import get_db
from app.models.alert import Alert
from app.models.dns_event import DnsEvent
from app.models.investigation import Incident
from app.models.lists import AllowlistEntry
from app.models.response import BlockAction, Honeytoken, NotificationChannel, NotificationDelivery
from app.response.blocklists import export_blocklist, is_never_block, validate_block_hostname
from app.response.honeytokens import check_honeytoken_hit, generate_canary_hostname
from app.response.notifications import format_channel_message, is_in_quiet_hours
from app.response.siem_reports import (
    format_opensearch_bulk,
    format_syslog_cef,
    render_incident_markdown,
    render_minimal_pdf,
)
from app.threat_intel.ssrf import SsrfBlockedError, validate_outbound_url

router = APIRouter(prefix="/api/v1/response", tags=["response"])


class ChannelCreate(BaseModel):
    """Payload to create a notification channel (secret is write-only)."""

    name: str = Field(min_length=1, max_length=80)
    channel_type: str = Field(pattern="^(email|slack|discord|telegram|webhook)$")
    secret: str = Field(default="", max_length=512)
    quiet_start_hour: int | None = Field(default=None, ge=0, le=23)
    quiet_end_hour: int | None = Field(default=None, ge=0, le=23)
    quiet_timezone: str = Field(default="UTC", max_length=64)
    critical_override: bool = True
    rate_per_minute: int = Field(default=20, ge=1, le=600)


class BlockPropose(BaseModel):
    """Payload to propose a blocklist action (subject to NEVER-BLOCK + collateral dry-run)."""

    domain: str = Field(min_length=3, max_length=255)
    reason: str = Field(default="Corroborated threat", max_length=500)
    evidence_ref: str = Field(default="", max_length=255)
    owner: str = Field(default="analyst", max_length=120)
    ttl_days: int = Field(default=7, ge=1, le=90)


class BlockDecision(BaseModel):
    """Payload to approve, reject, or rollback a block action."""

    decision: str = Field(pattern="^(approve|reject|rollback)$")
    actor: str = Field(default="admin", max_length=120)


class HoneytokenCreate(BaseModel):
    """Payload to create a honeytoken canary domain."""

    label: str = Field(min_length=1, max_length=120)
    zone: str = Field(default="corp.internal", min_length=3, max_length=128)
    planted_location: str = Field(default="", max_length=255)
    owner: str = Field(default="security", max_length=120)
    ignore_ips: list[str] = Field(default_factory=list)


class HoneytokenCheck(BaseModel):
    """Payload to evaluate a DNS query against active honeytokens."""

    qname: str = Field(min_length=1, max_length=255)
    client_ip: str = Field(min_length=1, max_length=128)
    event_id: str = Field(default="", max_length=64)


@router.get("/channels")
async def list_channels(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List notification channels (secrets are never returned; masked last 4 only)."""
    rows = (
        (await db.execute(select(NotificationChannel).order_by(NotificationChannel.name.asc())))
        .scalars()
        .all()
    )
    return [
        {
            "id": c.id,
            "name": c.name,
            "channel_type": c.channel_type,
            "secret_last4": c.secret_last4,
            "enabled": c.enabled,
            "quiet_start_hour": c.quiet_start_hour,
            "quiet_end_hour": c.quiet_end_hour,
            "quiet_timezone": c.quiet_timezone,
            "critical_override": c.critical_override,
            "rate_per_minute": c.rate_per_minute,
        }
        for c in rows
    ]


@router.post(
    "/channels",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin_token)],
)
async def create_channel(
    payload: ChannelCreate, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Create a notification channel with encrypted write-only secret."""
    settings: Settings = request.app.state.settings
    if payload.channel_type == "webhook" and payload.secret.strip().startswith(
        ("http://", "https://")
    ):
        try:
            validate_outbound_url(payload.secret.strip(), allow_http=False)
        except SsrfBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Webhook URL blocked by SSRF policy: {exc}",
            ) from exc
    ch = NotificationChannel(
        name=payload.name,
        channel_type=payload.channel_type,
        secret_encrypted=encrypt_secret(payload.secret, settings.notification_encryption_key),
        secret_last4=mask_last4(payload.secret),
        quiet_start_hour=payload.quiet_start_hour,
        quiet_end_hour=payload.quiet_end_hour,
        quiet_timezone=payload.quiet_timezone,
        critical_override=payload.critical_override,
        rate_per_minute=payload.rate_per_minute,
    )
    db.add(ch)
    await db.commit()
    await db.refresh(ch)
    return {
        "id": ch.id,
        "name": ch.name,
        "channel_type": ch.channel_type,
        "secret_last4": ch.secret_last4,
        "enabled": ch.enabled,
    }


@router.post("/channels/{channel_id}/test", dependencies=[Depends(require_admin_token)])
async def test_channel_delivery(
    channel_id: int,
    severity: int = Query(default=50, ge=0, le=100),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Enqueue an idempotent formatted test notification (offline-safe, respects quiet hours)."""
    ch = (
        await db.execute(select(NotificationChannel).where(NotificationChannel.id == channel_id))
    ).scalar_one_or_none()
    if ch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found")

    suppressed = is_in_quiet_hours(
        now_utc=datetime.now(UTC),
        start_hour=ch.quiet_start_hour,
        end_hour=ch.quiet_end_hour,
        tz_name=ch.quiet_timezone,
        severity=severity,
        critical_override=ch.critical_override,
    )
    dedupe_key = f"test:{ch.id}:{datetime.now(UTC).strftime('%Y%m%d%H%M%S%f')}"
    preview = format_channel_message(
        ch.channel_type,
        "Test Alert: evil.example.com",
        "Sample notification from https://evil.example.com",
    )
    deliv = NotificationDelivery(
        channel_id=ch.id,
        dedupe_key=dedupe_key,
        severity=severity,
        title="Test Notification",
        status="suppressed_quiet_hours" if suppressed else "delivered",
        attempts=1,
        delivered_at=None if suppressed else datetime.now(UTC),
    )
    db.add(deliv)
    await db.commit()
    return {"delivery_id": deliv.id, "status": deliv.status, "preview": preview}


@router.get("/deliveries")
async def list_deliveries(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List outbound notification delivery history & dead-letter records."""
    rows = (
        (
            await db.execute(
                select(NotificationDelivery)
                .order_by(NotificationDelivery.created_at.desc())
                .limit(100)
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": d.id,
            "channel_id": d.channel_id,
            "dedupe_key": d.dedupe_key,
            "severity": d.severity,
            "title": d.title,
            "status": d.status,
            "attempts": d.attempts,
            "last_error": d.last_error,
            "created_at": d.created_at.isoformat(),
        }
        for d in rows
    ]


@router.get("/blocks")
async def list_blocks(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List block actions across proposed, active, expired, and rolled-back states."""
    rows = (
        (await db.execute(select(BlockAction).order_by(BlockAction.created_at.desc()).limit(200)))
        .scalars()
        .all()
    )
    return [
        {
            "id": b.id,
            "domain": b.domain,
            "status": b.status,
            "reason": b.reason,
            "evidence_ref": b.evidence_ref,
            "owner": b.owner,
            "approved_by": b.approved_by,
            "collateral_clients": b.collateral_clients,
            "collateral_queries": b.collateral_queries,
            "expires_at": b.expires_at.isoformat(),
        }
        for b in rows
    ]


@router.post(
    "/blocks/propose",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin_token)],
)
async def propose_block(
    payload: BlockPropose, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Propose a block action after strict hostname validation, NEVER-BLOCK & dry-run check."""
    try:
        host = validate_block_hostname(payload.domain)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    allow_rows = (await db.execute(select(AllowlistEntry.value))).scalars().all()
    blocked, why = is_never_block(host, extra_allowlist=set(allow_rows))
    if blocked:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Refused by safety policy: {why}",
        )

    since = datetime.now(UTC) - timedelta(days=7)
    collateral_queries = int(
        (
            await db.execute(
                select(func.count(DnsEvent.id)).where(
                    DnsEvent.qname_norm == host, DnsEvent.timestamp >= since
                )
            )
        ).scalar_one()
        or 0
    )
    collateral_clients = int(
        (
            await db.execute(
                select(func.count(func.distinct(DnsEvent.client_ip))).where(
                    DnsEvent.qname_norm == host, DnsEvent.timestamp >= since
                )
            )
        ).scalar_one()
        or 0
    )

    action = BlockAction(
        domain=host,
        status="proposed",
        reason=payload.reason,
        evidence_ref=payload.evidence_ref,
        owner=payload.owner,
        proposed_by=payload.owner,
        collateral_clients=collateral_clients,
        collateral_queries=collateral_queries,
        expires_at=datetime.now(UTC) + timedelta(days=payload.ttl_days),
    )
    db.add(action)
    await db.commit()
    await db.refresh(action)
    return {
        "id": action.id,
        "domain": action.domain,
        "status": action.status,
        "collateral_clients": action.collateral_clients,
        "collateral_queries": action.collateral_queries,
        "expires_at": action.expires_at.isoformat(),
    }


@router.post("/blocks/{block_id}/decision", dependencies=[Depends(require_admin_token)])
async def decide_block(
    block_id: int, payload: BlockDecision, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Approve, reject, or roll back a block action with audit metadata."""
    action = (
        await db.execute(select(BlockAction).where(BlockAction.id == block_id))
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Block action not found")
    mapping = {"approve": "active", "reject": "rejected", "rollback": "rolled_back"}
    action.status = mapping[payload.decision]
    action.approved_by = payload.actor
    action.updated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(action)
    return {
        "id": action.id,
        "domain": action.domain,
        "status": action.status,
        "approved_by": action.approved_by,
    }


@router.get("/blocks/export/{fmt}")
async def download_blocklist_export(
    fmt: str, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    """Export active (non-expired) approved blocks in resolver-ready syntax with ETag."""
    now = datetime.now(UTC)
    rows = (
        (
            await db.execute(
                select(BlockAction.domain).where(
                    BlockAction.status.in_(["approved", "active"]),
                    BlockAction.expires_at > now,
                )
            )
        )
        .scalars()
        .all()
    )
    try:
        content, media, etag = export_blocklist(list(rows), fmt)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    return Response(content=content, media_type=media, headers={"ETag": etag})


@router.get("/honeytokens")
async def list_honeytokens(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List honeytoken canary domains."""
    rows = (
        (await db.execute(select(Honeytoken).order_by(Honeytoken.created_at.desc())))
        .scalars()
        .all()
    )
    return [
        {
            "id": t.id,
            "hostname": t.hostname,
            "zone": t.zone,
            "label": t.label,
            "planted_location": t.planted_location,
            "owner": t.owner,
            "status": t.status,
            "hit_count": t.hit_count,
            "last_hit_at": t.last_hit_at.isoformat() if t.last_hit_at else None,
        }
        for t in rows
    ]


@router.post(
    "/honeytokens",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_admin_token)],
)
async def create_honeytoken(
    payload: HoneytokenCreate, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Generate and register a new honeytoken canary domain."""
    hostname = generate_canary_hostname(payload.label, payload.zone)
    token = Honeytoken(
        hostname=hostname,
        zone=payload.zone.strip().lower().strip("."),
        label=payload.label,
        planted_location=payload.planted_location,
        owner=payload.owner,
        ignore_ips=payload.ignore_ips[:50],
    )
    db.add(token)
    await db.commit()
    await db.refresh(token)
    return {"id": token.id, "hostname": token.hostname, "status": token.status}


@router.post("/honeytokens/{token_id}/retire", dependencies=[Depends(require_admin_token)])
async def retire_honeytoken(token_id: int, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Retire a honeytoken canary domain."""
    token = (
        await db.execute(select(Honeytoken).where(Honeytoken.id == token_id))
    ).scalar_one_or_none()
    if token is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Honeytoken not found")
    token.status = "retired"
    await db.commit()
    return {"id": token.id, "hostname": token.hostname, "status": token.status}


@router.post("/honeytokens/check", dependencies=[Depends(require_admin_token)])
async def evaluate_honeytoken_query(
    payload: HoneytokenCheck, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Evaluate a DNS query against active honeytokens and raise alert on hit."""
    alert = await check_honeytoken_hit(
        db, qname=payload.qname, client_ip=payload.client_ip, event_id=payload.event_id
    )
    return {"hit": alert is not None, "alert_id": alert.id if alert else None}


@router.get("/siem/cef")
async def export_siem_cef(db: AsyncSession = Depends(get_db)) -> Response:
    """Export recent alerts as RFC 5424 syslog CEF lines."""
    alerts = (
        (await db.execute(select(Alert).order_by(Alert.last_seen.desc()).limit(100)))
        .scalars()
        .all()
    )
    lines = [
        format_syslog_cef(
            {
                "detector": a.detector_id or a.detector,
                "severity": a.severity,
                "title": a.title,
                "client_ip": a.client_ip,
                "domain": a.domain,
            }
        )
        for a in alerts
    ]
    return Response(content="\n".join(lines) + ("\n" if lines else ""), media_type="text/plain")


@router.get("/siem/opensearch")
async def export_siem_opensearch(db: AsyncSession = Depends(get_db)) -> Response:
    """Export recent alerts in OpenSearch/Elasticsearch bulk NDJSON format."""
    alerts = (
        (await db.execute(select(Alert).order_by(Alert.last_seen.desc()).limit(100)))
        .scalars()
        .all()
    )
    recs = [
        {
            "id": a.id,
            "detector": a.detector_id or a.detector,
            "severity": a.severity,
            "title": a.title,
            "client_ip": a.client_ip,
            "domain": a.domain,
            "timestamp": a.last_seen.isoformat(),
        }
        for a in alerts
    ]
    return Response(content=format_opensearch_bulk(recs), media_type="application/x-ndjson")


@router.get("/reports/{incident_id}")
async def generate_incident_report(
    incident_id: int,
    fmt: str = Query(default="md", alias="format", pattern="^(md|pdf)$"),
    redacted: bool = Query(default=False),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Generate a Markdown or PDF incident report with SHA-256 evidence bundle hash."""
    inc = (
        await db.execute(select(Incident).where(Incident.id == incident_id))
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    md, digest = render_incident_markdown(
        {
            "id": inc.id,
            "title": inc.title,
            "status": inc.status,
            "severity": inc.severity,
            "confidence": inc.confidence,
            "primary_client": inc.primary_client,
            "entities": inc.entities,
            "finding_ids": inc.finding_ids,
            "mitre_techniques": inc.mitre_techniques,
            "reasons": inc.reasons,
            "timeline": inc.timeline,
        },
        redacted=redacted,
    )
    if fmt == "pdf":
        pdf_bytes = render_minimal_pdf(md)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"X-Evidence-SHA256": digest},
        )
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"X-Evidence-SHA256": digest},
    )
