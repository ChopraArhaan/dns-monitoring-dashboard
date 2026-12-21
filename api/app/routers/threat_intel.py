"""Threat intelligence, enrichment, reputation, feeds, watchlist, hunting & STIX/TAXII API."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.session import get_db
from app.models.alert import Alert
from app.models.dns_event import DnsEvent
from app.models.threat_intel import EnrichmentCache, HuntJob, ThreatFeed, WatchlistIoc
from app.threat_intel.feeds import import_feed_text, refresh_feed, seed_default_feeds
from app.threat_intel.hunting import import_stix_bundle, poll_taxii_collection, run_retroactive_hunt
from app.threat_intel.providers import EnrichmentRegistry
from app.threat_intel.reputation import compute_domain_reputation
from app.threat_intel.ssrf import SsrfBlockedError

router = APIRouter(prefix="/api/v1/intel", tags=["threat-intel"])


class WatchlistCreate(BaseModel):
    """Payload to add an IOC to the watchlist."""

    ioc_type: str = Field(pattern="^(domain|wildcard|glob|ip|cidr)$")
    value: str = Field(min_length=1, max_length=255)
    source: str = Field(default="manual", max_length=64)
    tags: list[str] = Field(default_factory=list)
    notes: str | None = Field(default=None, max_length=500)
    run_hunt: bool = True
    lookback_days: int = Field(default=7, ge=1, le=30)


class HuntRequest(BaseModel):
    """Payload to trigger a retroactive historical hunt."""

    ioc_type: str = Field(pattern="^(domain|wildcard|glob|ip|cidr)$")
    ioc_value: str = Field(min_length=1, max_length=255)
    lookback_days: int = Field(default=7, ge=1, le=30)


class FeedTextImport(BaseModel):
    """Payload for offline feed import (hosts or domain list)."""

    text: str = Field(min_length=1, max_length=2_000_000)


class TaxiiPollRequest(BaseModel):
    """Payload to poll an external TAXII 2.1 collection endpoint (SSRF-guarded)."""

    collection_url: str = Field(min_length=8, max_length=512)


def _get_registry(request: Request) -> EnrichmentRegistry:
    reg: EnrichmentRegistry | None = getattr(request.app.state, "enrichment_registry", None)
    if reg is None:
        settings: Settings = request.app.state.settings
        reg = EnrichmentRegistry(settings)
        request.app.state.enrichment_registry = reg
    return reg


@router.get("/providers")
async def list_providers(request: Request) -> list[dict[str, Any]]:
    """Return configured enrichment providers, privacy levels, and breaker status."""
    return _get_registry(request).list_status()


@router.get("/feeds")
async def list_feeds(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List threat-intelligence feeds with license, attribution, and refresh status."""
    await seed_default_feeds(db)
    feeds = (await db.execute(select(ThreatFeed).order_by(ThreatFeed.name.asc()))).scalars().all()
    return [
        {
            "id": f.id,
            "name": f.name,
            "feed_type": f.feed_type,
            "url": f.url,
            "license_note": f.license_note,
            "attribution": f.attribution,
            "enabled": f.enabled,
            "entry_count": f.entry_count,
            "last_success_at": f.last_success_at.isoformat() if f.last_success_at else None,
            "last_refresh_at": f.last_refresh_at.isoformat() if f.last_refresh_at else None,
            "last_error": f.last_error,
        }
        for f in feeds
    ]


@router.post("/feeds/{name}/import-text")
async def import_feed_offline(
    name: str, payload: FeedTextImport, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Import domains/hosts text offline into a named feed without network access."""
    await seed_default_feeds(db)
    feed = (
        await db.execute(select(ThreatFeed).where(ThreatFeed.name == name))
    ).scalar_one_or_none()
    if feed is None:
        feed = ThreatFeed(
            name=name[:64],
            feed_type="domains",
            url="",
            license_note="Custom local import",
            attribution="Local analyst",
            enabled=True,
        )
        db.add(feed)
        await db.flush()
    added = await import_feed_text(db, feed, payload.text)
    return {"feed": feed.name, "added": added, "total_entries": feed.entry_count}


@router.post("/feeds/{name}/refresh")
async def trigger_feed_refresh(name: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Refresh a remote abuse feed URL (SSRF-guarded)."""
    await seed_default_feeds(db)
    feed = (
        await db.execute(select(ThreatFeed).where(ThreatFeed.name == name))
    ).scalar_one_or_none()
    if feed is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Feed not found")
    try:
        added = await refresh_feed(db, feed)
    except SsrfBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Feed refresh failed: {type(exc).__name__}",
        ) from exc
    return {"feed": feed.name, "added": added, "total_entries": feed.entry_count}


@router.get("/reputation/{domain}")
async def get_domain_reputation(
    domain: str, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Compute and return unified explainable domain reputation score (0-100)."""
    settings: Settings = request.app.state.settings
    return await compute_domain_reputation(db, domain, config_path=settings.reputation_config_path)


@router.get("/domain/{domain}")
async def get_domain_detail(
    domain: str, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Return enrichment cache, reputation breakdown, query stats, and linked alerts."""
    norm = domain.strip().lower().rstrip(".")
    settings: Settings = request.app.state.settings
    reputation = await compute_domain_reputation(
        db, norm, config_path=settings.reputation_config_path
    )
    cache_rows = (
        (await db.execute(select(EnrichmentCache).where(EnrichmentCache.subject == norm)))
        .scalars()
        .all()
    )
    enrichments = {
        r.provider: {
            "is_hit": r.is_hit,
            "is_negative": r.is_negative,
            "data": r.data,
            "error": r.error,
            "fetched_at": r.fetched_at.isoformat(),
        }
        for r in cache_rows
    }

    stats = (
        await db.execute(
            select(
                func.count(DnsEvent.id),
                func.min(DnsEvent.timestamp),
                func.max(DnsEvent.timestamp),
            ).where(DnsEvent.qname_norm == norm)
        )
    ).one()
    client_rows = (
        await db.execute(
            select(DnsEvent.client_ip, func.count(DnsEvent.id))
            .where(DnsEvent.qname_norm == norm)
            .group_by(DnsEvent.client_ip)
            .order_by(func.count(DnsEvent.id).desc())
            .limit(20)
        )
    ).all()
    alert_rows = (
        (
            await db.execute(
                select(Alert).where(Alert.domain == norm).order_by(Alert.last_seen.desc()).limit(20)
            )
        )
        .scalars()
        .all()
    )

    return {
        "domain": norm,
        "reputation": reputation,
        "enrichments": enrichments,
        "query_count": int(stats[0] or 0),
        "first_seen": stats[1].isoformat() if stats[1] else None,
        "last_seen": stats[2].isoformat() if stats[2] else None,
        "clients": [{"client_ip": str(ip), "count": int(c)} for ip, c in client_rows],
        "alerts": [
            {
                "id": a.id,
                "detector": a.detector_id or a.detector,
                "severity": a.severity,
                "status": a.status,
                "title": a.title,
                "last_seen": a.last_seen.isoformat(),
            }
            for a in alert_rows
        ],
    }


@router.get("/watchlist")
async def list_watchlist(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List IOC watchlist entries."""
    rows = (
        (await db.execute(select(WatchlistIoc).order_by(WatchlistIoc.created_at.desc())))
        .scalars()
        .all()
    )
    return [
        {
            "id": r.id,
            "ioc_type": r.ioc_type,
            "value": r.value,
            "source": r.source,
            "tags": r.tags or [],
            "notes": r.notes,
            "enabled": r.enabled,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/watchlist", status_code=status.HTTP_201_CREATED)
async def add_watchlist_ioc(
    payload: WatchlistCreate, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Create a watchlist IOC and optionally run a retroactive historical hunt."""
    norm_val = payload.value.strip().lower().rstrip(".")
    ioc = WatchlistIoc(
        ioc_type=payload.ioc_type,
        value=norm_val,
        source=payload.source,
        tags=payload.tags[:10],
        notes=payload.notes,
        enabled=True,
        created_at=datetime.now(UTC),
    )
    db.add(ioc)
    await db.commit()
    await db.refresh(ioc)

    hunt_summary: dict[str, Any] | None = None
    if payload.run_hunt:
        settings: Settings = request.app.state.settings
        job = await run_retroactive_hunt(
            db,
            ioc_type=ioc.ioc_type,
            ioc_value=ioc.value,
            ioc_id=ioc.id,
            lookback_days=payload.lookback_days,
            max_window_days=settings.hunt_max_window_days,
            batch_size=settings.hunt_batch_size,
        )
        hunt_summary = {
            "id": job.id,
            "status": job.status,
            "scanned_events": job.scanned_events,
            "hit_count": job.hit_count,
            "matched_clients": job.matched_clients,
        }

    return {
        "id": ioc.id,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "source": ioc.source,
        "tags": ioc.tags,
        "notes": ioc.notes,
        "hunt": hunt_summary,
    }


@router.delete("/watchlist/{ioc_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_watchlist_ioc(ioc_id: int, db: AsyncSession = Depends(get_db)) -> None:
    """Remove an IOC from the watchlist."""
    ioc = (
        await db.execute(select(WatchlistIoc).where(WatchlistIoc.id == ioc_id))
    ).scalar_one_or_none()
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found")
    await db.delete(ioc)
    await db.commit()


@router.get("/hunts")
async def list_hunts(
    limit: int = Query(default=25, ge=1, le=100), db: AsyncSession = Depends(get_db)
) -> list[dict[str, Any]]:
    """List recent retroactive hunt jobs."""
    rows = (
        (await db.execute(select(HuntJob).order_by(HuntJob.created_at.desc()).limit(limit)))
        .scalars()
        .all()
    )
    return [
        {
            "id": j.id,
            "ioc_id": j.ioc_id,
            "ioc_type": j.ioc_type,
            "ioc_value": j.ioc_value,
            "status": j.status,
            "lookback_days": j.lookback_days,
            "scanned_events": j.scanned_events,
            "hit_count": j.hit_count,
            "first_seen": j.first_seen.isoformat() if j.first_seen else None,
            "last_seen": j.last_seen.isoformat() if j.last_seen else None,
            "matched_clients": j.matched_clients or [],
            "error": j.error,
            "created_at": j.created_at.isoformat(),
        }
        for j in rows
    ]


@router.post("/hunts", status_code=status.HTTP_201_CREATED)
async def create_hunt(
    payload: HuntRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Run a retroactive hunt over stored history."""
    settings: Settings = request.app.state.settings
    job = await run_retroactive_hunt(
        db,
        ioc_type=payload.ioc_type,
        ioc_value=payload.ioc_value.strip().lower().rstrip("."),
        lookback_days=payload.lookback_days,
        max_window_days=settings.hunt_max_window_days,
        batch_size=settings.hunt_batch_size,
    )
    return {
        "id": job.id,
        "status": job.status,
        "scanned_events": job.scanned_events,
        "hit_count": job.hit_count,
        "matched_clients": job.matched_clients or [],
        "evidence_event_ids": job.evidence_event_ids or [],
        "first_seen": job.first_seen.isoformat() if job.first_seen else None,
        "last_seen": job.last_seen.isoformat() if job.last_seen else None,
    }


@router.post("/stix/import")
async def import_stix(bundle: dict[str, Any], db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Import supported STIX 2.1 indicator objects into the watchlist."""
    return await import_stix_bundle(db, bundle, source="stix")


@router.post("/taxii/poll")
async def poll_taxii(
    payload: TaxiiPollRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Poll an allowlisted TAXII 2.1 collection endpoint safely (SSRF-guarded)."""
    from urllib.parse import urlparse

    settings: Settings = request.app.state.settings
    parsed = urlparse(payload.collection_url.strip())
    req_host = (parsed.hostname or "").lower()
    allowed_hosts = [
        h.strip().lower() for h in settings.taxii_allowed_hosts.split(",") if h.strip()
    ]
    # Bind the target host strictly to the configured allowlist entry, never user input
    matched_host = next((entry for entry in allowed_hosts if entry == req_host), None)
    if parsed.scheme.lower() not in ("http", "https") or matched_host is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TAXII host is not in TAXII_ALLOWED_HOSTS allowlist",
        )
    safe_path = parsed.path if parsed.path.startswith("/") else f"/{parsed.path}"
    safe_url = f"https://{matched_host}{safe_path}"
    try:
        return await poll_taxii_collection(db, safe_url, timeout_s=settings.taxii_timeout_s)
    except SsrfBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"TAXII poll failed: {type(exc).__name__}",
        ) from exc
