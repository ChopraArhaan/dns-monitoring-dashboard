"""Phase 10 AI-assisted analyst API router (safe, optional, off by default)."""

from __future__ import annotations

import hashlib
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.nl_query import (
    StructuredQuery,
    execute_structured_query,
    translate_nl_query,
)
from app.ai.privacy import DataMinimizer, scrub_secrets
from app.ai.provider import (
    ALLOWED_PROVIDERS,
    HOSTED_PROVIDER_DISCLOSED_FIELDS,
    CircuitBreaker,
    LLMProvider,
    create_provider_from_config,
)
from app.ai.summaries import (
    EvidenceItem,
    EvidencePacket,
    SummaryOutput,
    build_alert_evidence_packet,
    build_incident_evidence_packet,
    compute_digest_data,
    format_evidence_prompt,
    generate_grounded_summary,
    render_digest_markdown,
    verify_grounding,
)
from app.core.config import Settings
from app.core.security import encrypt_secret, mask_last4, require_admin_token
from app.db.session import get_db
from app.models.ai import AiAuditLog, AiConfig, AiDigest, AiSummaryCache
from app.models.alert import Alert
from app.models.dns_event import DnsEvent
from app.models.investigation import Incident
from app.models.response import NotificationChannel, NotificationDelivery
from app.response.notifications import format_channel_message

router = APIRouter(prefix="/api/v1/ai", tags=["ai"])

_RATE_WINDOWS: dict[str, deque[float]] = defaultdict(deque)
_SHARED_BREAKER = CircuitBreaker(threshold=3, reset_seconds=60.0)


def _check_rate_limit(client_key: str, limit_per_minute: int) -> None:
    now = time.monotonic()
    q = _RATE_WINDOWS[client_key]
    while q and (now - q[0]) > 60.0:
        q.popleft()
    if len(q) >= max(1, limit_per_minute):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="AI request rate limit exceeded. Try again shortly.",
        )
    q.append(now)


async def _get_or_create_config(db: AsyncSession) -> AiConfig:
    cfg = (
        await db.execute(select(AiConfig).order_by(AiConfig.id.asc()).limit(1))
    ).scalar_one_or_none()
    if cfg is None:
        cfg = AiConfig(
            enabled=False,
            kill_switch=False,
            provider="none",
            endpoint="",
            model="",
            api_key_encrypted="",
            api_key_last4="",
            pseudonymize_ips=True,
            hash_internal_domains=True,
            max_evidence_bytes=8192,
            store_full_prompts=False,
            max_tokens_per_request=1024,
            daily_budget_tokens=100_000,
            rate_limit_per_minute=30,
            digest_enabled=False,
            digest_period="daily",
        )
        db.add(cfg)
        await db.commit()
        await db.refresh(cfg)
    return cfg


def _build_minimizer(cfg: AiConfig, settings: Settings) -> DataMinimizer:
    key = settings.pseudonymize_secret.strip() or settings.notification_encryption_key.strip()
    if (cfg.pseudonymize_ips or cfg.hash_internal_domains) and not key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="pseudonymize_secret must be configured when AI pseudonymization is enabled",
        )
    return DataMinimizer(
        pseudonymize_ips=cfg.pseudonymize_ips,
        hash_internal_domains=cfg.hash_internal_domains,
        secret_key=key,
    )


def _active_provider(cfg: AiConfig, request: Request) -> LLMProvider:
    override: LLMProvider | None = getattr(request.app.state, "ai_provider_override", None)
    if override is not None:
        if not cfg.enabled or cfg.kill_switch:
            return create_provider_from_config(
                enabled=False,
                kill_switch=True,
                provider="none",
                endpoint="",
                model="",
                api_key_encrypted="",
                encryption_key="",
            )
        return override
    settings: Settings = request.app.state.settings
    return create_provider_from_config(
        enabled=cfg.enabled,
        kill_switch=cfg.kill_switch,
        provider=cfg.provider,
        endpoint=cfg.endpoint,
        model=cfg.model,
        api_key_encrypted=cfg.api_key_encrypted,
        encryption_key=settings.notification_encryption_key,
        breaker=_SHARED_BREAKER,
    )


async def _remaining_daily_budget(db: AsyncSession, daily_budget: int) -> int:
    since = datetime.now(UTC) - timedelta(days=1)
    used = int(
        (
            await db.execute(
                select(
                    func.coalesce(
                        func.sum(AiAuditLog.prompt_tokens + AiAuditLog.completion_tokens), 0
                    )
                ).where(AiAuditLog.created_at >= since)
            )
        ).scalar_one()
        or 0
    )
    return max(0, daily_budget - used)


async def _record_audit(
    db: AsyncSession,
    *,
    cfg: AiConfig,
    purpose: str,
    provider: str,
    model: str,
    user_label: str,
    content_hash: str,
    request_bytes: int = 0,
    response_bytes: int = 0,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    cache_hit: bool = False,
    grounded: bool = True,
    fallback_used: bool = False,
    fallback_reason: str = "",
    latency_ms: int = 0,
    raw_prompt: str = "",
) -> None:
    log = AiAuditLog(
        purpose=purpose,
        provider=provider,
        model=model,
        user_label=user_label[:120],
        request_bytes=request_bytes,
        response_bytes=response_bytes,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        content_hash=content_hash,
        cache_hit=cache_hit,
        grounded=grounded,
        fallback_used=fallback_used,
        fallback_reason=fallback_reason[:255],
        latency_ms=latency_ms,
        stored_prompt=(
            scrub_secrets(raw_prompt)[:8000] if cfg.store_full_prompts and raw_prompt else None
        ),
    )
    db.add(log)
    await db.commit()


class AiConfigUpdate(BaseModel):
    """Admin-only update payload for AI settings (api_key is write-only)."""

    enabled: bool | None = None
    kill_switch: bool | None = None
    provider: str | None = Field(default=None, max_length=32)
    endpoint: str | None = Field(default=None, max_length=512)
    model: str | None = Field(default=None, max_length=128)
    api_key: str | None = Field(default=None, max_length=512)
    pseudonymize_ips: bool | None = None
    hash_internal_domains: bool | None = None
    max_evidence_bytes: int | None = Field(default=None, ge=512, le=32_768)
    store_full_prompts: bool | None = None
    max_tokens_per_request: int | None = Field(default=None, ge=64, le=4096)
    daily_budget_tokens: int | None = Field(default=None, ge=0, le=10_000_000)
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=300)
    digest_enabled: bool | None = None
    digest_period: Literal["daily", "weekly"] | None = None
    digest_channel_id: int | None = None


class KillSwitchPayload(BaseModel):
    """Payload to flip the AI kill switch."""

    active: bool


class TranslateRequest(BaseModel):
    """Payload to translate a natural-language question into a StructuredQuery."""

    question: str = Field(min_length=1, max_length=400)


class ExplainOptions(BaseModel):
    """Options for generating or previewing an alert/incident explanation."""

    preview_only: bool = False
    regenerate: bool = False


class DigestGenerateRequest(BaseModel):
    """Request to compute and optionally deliver a daily/weekly digest."""

    period: Literal["daily", "weekly"] = "daily"
    channel_id: int | None = None
    include_ai_narrative: bool = True


def _serialize_config(cfg: AiConfig) -> dict[str, Any]:
    return {
        "enabled": cfg.enabled,
        "kill_switch": cfg.kill_switch,
        "configured": bool(cfg.enabled and not cfg.kill_switch and cfg.provider != "none"),
        "provider": cfg.provider,
        "endpoint": cfg.endpoint,
        "model": cfg.model,
        "api_key_last4": cfg.api_key_last4,
        "pseudonymize_ips": cfg.pseudonymize_ips,
        "hash_internal_domains": cfg.hash_internal_domains,
        "max_evidence_bytes": cfg.max_evidence_bytes,
        "store_full_prompts": cfg.store_full_prompts,
        "max_tokens_per_request": cfg.max_tokens_per_request,
        "daily_budget_tokens": cfg.daily_budget_tokens,
        "rate_limit_per_minute": cfg.rate_limit_per_minute,
        "digest_enabled": cfg.digest_enabled,
        "digest_period": cfg.digest_period,
        "digest_channel_id": cfg.digest_channel_id,
        "hosted_disclosed_fields": HOSTED_PROVIDER_DISCLOSED_FIELDS,
    }


@router.get("/status")
async def get_ai_status(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Return safe public AI availability status (no secrets)."""
    cfg = await _get_or_create_config(db)
    rem = await _remaining_daily_budget(db, cfg.daily_budget_tokens)
    return {
        "enabled": cfg.enabled,
        "kill_switch": cfg.kill_switch,
        "configured": bool(cfg.enabled and not cfg.kill_switch and cfg.provider != "none"),
        "provider": cfg.provider,
        "model": cfg.model,
        "api_key_last4": cfg.api_key_last4,
        "remaining_daily_tokens": rem,
        "hosted_disclosed_fields": HOSTED_PROVIDER_DISCLOSED_FIELDS,
    }


@router.get("/config", dependencies=[Depends(require_admin_token)])
async def get_ai_config(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Return admin AI configuration (API key is write-only; last 4 chars only)."""
    cfg = await _get_or_create_config(db)
    return _serialize_config(cfg)


@router.put("/config", dependencies=[Depends(require_admin_token)])
async def update_ai_config(
    payload: AiConfigUpdate, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Update AI provider, privacy toggles, budget limits, and write-only API key."""
    cfg = await _get_or_create_config(db)
    settings: Settings = request.app.state.settings

    if payload.provider is not None:
        if payload.provider not in ALLOWED_PROVIDERS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported provider. Allowed: {sorted(ALLOWED_PROVIDERS)}",
            )
        cfg.provider = payload.provider
    if payload.enabled is not None:
        cfg.enabled = payload.enabled
    if payload.kill_switch is not None:
        cfg.kill_switch = payload.kill_switch
    if payload.endpoint is not None:
        cfg.endpoint = payload.endpoint.strip()
    if payload.model is not None:
        cfg.model = payload.model.strip()
    if payload.api_key is not None:
        clean_key = payload.api_key.strip()
        cfg.api_key_encrypted = (
            encrypt_secret(clean_key, settings.notification_encryption_key) if clean_key else ""
        )
        cfg.api_key_last4 = mask_last4(clean_key) if clean_key else ""
    if payload.pseudonymize_ips is not None:
        cfg.pseudonymize_ips = payload.pseudonymize_ips
    if payload.hash_internal_domains is not None:
        cfg.hash_internal_domains = payload.hash_internal_domains
    if payload.max_evidence_bytes is not None:
        cfg.max_evidence_bytes = payload.max_evidence_bytes
    if payload.store_full_prompts is not None:
        cfg.store_full_prompts = payload.store_full_prompts
    if payload.max_tokens_per_request is not None:
        cfg.max_tokens_per_request = payload.max_tokens_per_request
    if payload.daily_budget_tokens is not None:
        cfg.daily_budget_tokens = payload.daily_budget_tokens
    if payload.rate_limit_per_minute is not None:
        cfg.rate_limit_per_minute = payload.rate_limit_per_minute
    if payload.digest_enabled is not None:
        cfg.digest_enabled = payload.digest_enabled
    if payload.digest_period is not None:
        cfg.digest_period = payload.digest_period
    if payload.digest_channel_id is not None:
        cfg.digest_channel_id = payload.digest_channel_id

    await db.commit()
    await db.refresh(cfg)
    return _serialize_config(cfg)


@router.post("/config/kill-switch", dependencies=[Depends(require_admin_token)])
async def toggle_kill_switch(
    payload: KillSwitchPayload, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Immediately disable or re-enable all outbound AI model calls."""
    cfg = await _get_or_create_config(db)
    cfg.kill_switch = payload.active
    await db.commit()
    await db.refresh(cfg)
    return {
        "kill_switch": cfg.kill_switch,
        "configured": bool(cfg.enabled and not cfg.kill_switch and cfg.provider != "none"),
    }


@router.get("/audit", dependencies=[Depends(require_admin_token)])
async def list_ai_audit(
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return recent AI call audit logs (never includes secrets)."""
    rows = (
        (await db.execute(select(AiAuditLog).order_by(AiAuditLog.created_at.desc()).limit(limit)))
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "purpose": r.purpose,
            "provider": r.provider,
            "model": r.model,
            "user_label": r.user_label,
            "request_bytes": r.request_bytes,
            "response_bytes": r.response_bytes,
            "prompt_tokens": r.prompt_tokens,
            "completion_tokens": r.completion_tokens,
            "content_hash": r.content_hash,
            "cache_hit": r.cache_hit,
            "grounded": r.grounded,
            "fallback_used": r.fallback_used,
            "fallback_reason": r.fallback_reason,
            "latency_ms": r.latency_ms,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/query/translate")
async def api_translate_query(
    payload: TranslateRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Translate NL question to a validated StructuredQuery + plain-English restatement."""
    cfg = await _get_or_create_config(db)
    client_host = request.client.host if request.client else "unknown"
    _check_rate_limit(f"nl:{client_host}", cfg.rate_limit_per_minute)

    remaining = await _remaining_daily_budget(db, cfg.daily_budget_tokens)
    provider = _active_provider(cfg, request)
    if remaining <= 0 and provider.name != "none":
        # Gracefully fall back to deterministic grammar when budget exhausted
        provider = create_provider_from_config(
            enabled=False,
            kill_switch=True,
            provider="none",
            endpoint="",
            model="",
            api_key_encrypted="",
            encryption_key="",
        )

    result = await translate_nl_query(
        payload.question,
        provider,
        max_tokens=min(cfg.max_tokens_per_request, 512),
    )
    q_hash = hashlib.sha256(payload.question.encode("utf-8")).hexdigest()
    await _record_audit(
        db,
        cfg=cfg,
        purpose="nl_query",
        provider=result["provider"],
        model=result["model"],
        user_label=client_host,
        content_hash=q_hash,
        request_bytes=result["request_bytes"],
        response_bytes=result["response_bytes"],
        prompt_tokens=result["prompt_tokens"],
        completion_tokens=result["completion_tokens"],
        grounded=True,
        fallback_used=result["fallback_used"],
        fallback_reason=result["fallback_reason"],
        latency_ms=result["latency_ms"],
        raw_prompt=result["prompt_preview"],
    )
    return result


@router.post("/query/execute")
async def api_execute_query(
    query: StructuredQuery, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Execute a user-confirmed StructuredQuery using strictly parameterized ORM queries."""
    return await execute_structured_query(db, query)


async def _run_explain_flow(
    *,
    db: AsyncSession,
    request: Request,
    cfg: AiConfig,
    packet: EvidencePacket,
    purpose: str,
    options: ExplainOptions,
) -> dict[str, Any]:
    prompt_preview = format_evidence_prompt(packet)
    if options.preview_only:
        return {
            "preview_only": True,
            "evidence_packet": packet.model_dump(),
            "prompt_preview": prompt_preview,
        }

    client_host = request.client.host if request.client else "unknown"
    _check_rate_limit(f"explain:{client_host}", cfg.rate_limit_per_minute)

    if not options.regenerate:
        cached = (
            await db.execute(
                select(AiSummaryCache).where(AiSummaryCache.evidence_hash == packet.data_hash)
            )
        ).scalar_one_or_none()
        if cached is not None:
            await _record_audit(
                db,
                cfg=cfg,
                purpose=purpose,
                provider=cached.provider,
                model=cached.model,
                user_label=client_host,
                content_hash=packet.data_hash,
                cache_hit=True,
                grounded=cached.grounded,
                fallback_used=cached.fallback_used,
            )
            return {
                "preview_only": False,
                "cache_hit": True,
                "summary": cached.summary_json,
                "ai_generated": not cached.fallback_used,
                "grounded": cached.grounded,
                "fallback_used": cached.fallback_used,
                "fallback_reason": "",
                "provider": cached.provider,
                "model": cached.model,
                "evidence_packet": packet.model_dump(),
                "prompt_preview": prompt_preview,
            }

    remaining = await _remaining_daily_budget(db, cfg.daily_budget_tokens)
    provider = _active_provider(cfg, request)
    if remaining <= 0 and provider.name != "none":
        provider = create_provider_from_config(
            enabled=False,
            kill_switch=True,
            provider="none",
            endpoint="",
            model="",
            api_key_encrypted="",
            encryption_key="",
        )

    res = await generate_grounded_summary(
        packet, provider, max_tokens=min(cfg.max_tokens_per_request, 768)
    )
    existing_cache = (
        await db.execute(
            select(AiSummaryCache).where(AiSummaryCache.evidence_hash == packet.data_hash)
        )
    ).scalar_one_or_none()
    if existing_cache is not None:
        existing_cache.summary_json = res["summary"]
        existing_cache.grounded = res["grounded"]
        existing_cache.provider = res["provider"]
        existing_cache.model = res["model"]
        existing_cache.fallback_used = res["fallback_used"]
    else:
        db.add(
            AiSummaryCache(
                evidence_hash=packet.data_hash,
                entity_type=packet.entity_type,
                entity_id=packet.entity_id,
                summary_json=res["summary"],
                grounded=res["grounded"],
                provider=res["provider"],
                model=res["model"],
                fallback_used=res["fallback_used"],
            )
        )
    await db.commit()

    await _record_audit(
        db,
        cfg=cfg,
        purpose=purpose,
        provider=res["provider"],
        model=res["model"],
        user_label=client_host,
        content_hash=packet.data_hash,
        request_bytes=res["request_bytes"],
        response_bytes=res["response_bytes"],
        prompt_tokens=res["prompt_tokens"],
        completion_tokens=res["completion_tokens"],
        cache_hit=False,
        grounded=res["grounded"],
        fallback_used=res["fallback_used"],
        fallback_reason=res["fallback_reason"],
        latency_ms=res["latency_ms"],
        raw_prompt=res["prompt_preview"],
    )
    return {
        "preview_only": False,
        "cache_hit": False,
        **res,
        "evidence_packet": packet.model_dump(),
    }


@router.post("/explain/alert/{alert_id}")
async def explain_alert(
    alert_id: int,
    options: ExplainOptions,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Explain an alert using only bounded stored evidence and grounding verification."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    cfg = await _get_or_create_config(db)
    events: list[DnsEvent] = []
    if alert.evidence_event_ids:
        events = list(
            (
                await db.execute(
                    select(DnsEvent)
                    .where(DnsEvent.event_id.in_(list(alert.evidence_event_ids)[:8]))
                    .limit(8)
                )
            )
            .scalars()
            .all()
        )
    mm = _build_minimizer(cfg, request.app.state.settings)
    packet = build_alert_evidence_packet(
        alert, events, minimizer=mm, max_bytes=cfg.max_evidence_bytes
    )
    return await _run_explain_flow(
        db=db,
        request=request,
        cfg=cfg,
        packet=packet,
        purpose="explain_alert",
        options=options,
    )


@router.post("/explain/incident/{incident_id}")
async def explain_incident(
    incident_id: int,
    options: ExplainOptions,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Explain an incident using only bounded stored evidence and grounding verification."""
    inc = (
        await db.execute(select(Incident).where(Incident.id == incident_id))
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    cfg = await _get_or_create_config(db)
    mm = _build_minimizer(cfg, request.app.state.settings)
    packet = build_incident_evidence_packet(inc, minimizer=mm, max_bytes=cfg.max_evidence_bytes)
    return await _run_explain_flow(
        db=db,
        request=request,
        cfg=cfg,
        packet=packet,
        purpose="explain_incident",
        options=options,
    )


@router.get("/digests")
async def list_digests(
    limit: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List previously generated daily/weekly digests."""
    rows = (
        (await db.execute(select(AiDigest).order_by(AiDigest.created_at.desc()).limit(limit)))
        .scalars()
        .all()
    )
    return [
        {
            "id": d.id,
            "period": d.period,
            "window_start": d.window_start.isoformat(),
            "window_end": d.window_end.isoformat(),
            "data": d.data_json,
            "narrative_text": d.narrative_text,
            "markdown": d.markdown,
            "grounded": d.grounded,
            "fallback_used": d.fallback_used,
            "delivered_channel_id": d.delivered_channel_id,
            "delivery_id": d.delivery_id,
            "created_at": d.created_at.isoformat(),
        }
        for d in rows
    ]


@router.post("/digests/generate")
async def generate_digest(
    payload: DigestGenerateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Generate a daily/weekly digest (code-computed stats + optional grounded AI narrative)."""
    cfg = await _get_or_create_config(db)
    win_start, win_end, data = await compute_digest_data(db, payload.period)

    narrative = ""
    ai_gen = False
    grounded = True
    fallback_used = True

    if payload.include_ai_narrative:
        provider = _active_provider(cfg, request)
        if provider.name != "none":
            items = [
                EvidenceItem(
                    id="D-EV", kind="metric", label="Total events", value=str(data["total_events"])
                ),
                EvidenceItem(
                    id="D-AL", kind="metric", label="Total alerts", value=str(data["total_alerts"])
                ),
                EvidenceItem(
                    id="D-FP",
                    kind="metric",
                    label="False positives",
                    value=str(data["false_positive_alerts"]),
                ),
                EvidenceItem(
                    id="D-DEV", kind="metric", label="New devices", value=str(data["new_devices"])
                ),
                EvidenceItem(
                    id="D-FEED",
                    kind="metric",
                    label="Healthy feeds",
                    value=f"{data['healthy_feeds']}/{data['total_feeds']}",
                ),
            ]
            pkt = EvidencePacket(
                entity_type="digest",
                entity_id=0,
                items=items,
                data_hash=hashlib.sha256(str(data).encode("utf-8")).hexdigest(),
            )
            res = await generate_grounded_summary(pkt, provider, max_tokens=512)
            out = SummaryOutput.model_validate(res["summary"])
            ver = verify_grounding(out, pkt)
            if ver.grounded and res["ai_generated"]:
                narrative = out.summary
                ai_gen = True
                grounded = True
                fallback_used = False
            else:
                narrative = out.summary
                ai_gen = False
                grounded = ver.grounded
                fallback_used = True

            await _record_audit(
                db,
                cfg=cfg,
                purpose="digest_narrative",
                provider=res["provider"],
                model=res["model"],
                user_label="digest",
                content_hash=pkt.data_hash,
                request_bytes=res["request_bytes"],
                response_bytes=res["response_bytes"],
                prompt_tokens=res["prompt_tokens"],
                completion_tokens=res["completion_tokens"],
                grounded=grounded,
                fallback_used=fallback_used,
                fallback_reason=res["fallback_reason"],
                latency_ms=res["latency_ms"],
            )

    if not narrative:
        narrative = (
            f"Recorded {data['total_events']} DNS events, {data['total_alerts']} alerts "
            f"({data['false_positive_alerts']} false positives), "
            f"and {data['new_devices']} new devices."
        )

    markdown = render_digest_markdown(data, narrative=narrative, ai_generated=ai_gen)
    delivery_id: int | None = None
    delivered_ch: int | None = None

    if payload.channel_id is not None:
        ch = (
            await db.execute(
                select(NotificationChannel).where(NotificationChannel.id == payload.channel_id)
            )
        ).scalar_one_or_none()
        if ch is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Notification channel not found"
            )
        msg_preview = format_channel_message(
            ch.channel_type, f"{payload.period.capitalize()} DNS Digest", narrative
        )
        deliv = NotificationDelivery(
            channel_id=ch.id,
            dedupe_key=f"digest:{payload.period}:{ch.id}:{datetime.now(UTC).strftime('%Y%m%d%H%M%S%f')}",
            severity=30,
            title=f"{payload.period.capitalize()} DNS Digest ({len(msg_preview)}b)",
            status="delivered",
            attempts=1,
            delivered_at=datetime.now(UTC),
        )
        db.add(deliv)
        await db.flush()
        delivery_id = deliv.id
        delivered_ch = ch.id

    digest = AiDigest(
        period=payload.period,
        window_start=win_start,
        window_end=win_end,
        data_json=data,
        narrative_text=narrative,
        markdown=markdown,
        grounded=grounded,
        fallback_used=fallback_used,
        delivered_channel_id=delivered_ch,
        delivery_id=delivery_id,
    )
    db.add(digest)
    await db.commit()
    await db.refresh(digest)

    return {
        "id": digest.id,
        "period": digest.period,
        "data": digest.data_json,
        "narrative_text": digest.narrative_text,
        "markdown": digest.markdown,
        "ai_generated": ai_gen,
        "grounded": digest.grounded,
        "fallback_used": digest.fallback_used,
        "delivered_channel_id": digest.delivered_channel_id,
        "delivery_id": digest.delivery_id,
    }
