"""Phase 8 investigation API: graph, passive DNS, time-travel, incidents, MITRE & notes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.session import get_db
from app.investigation.correlator import (
    load_mitre_map,
    load_pinned_mitre,
    run_correlation_job,
    sanitize_note_text,
    validate_mitre_map,
)
from app.investigation.graph import build_graph_neighbors
from app.investigation.passive_dns import (
    get_domain_passive_history,
    get_reverse_ip_history,
    get_time_travel_snapshot,
)
from app.models.investigation import AnalystNote, Incident

router = APIRouter(prefix="/api/v1/investigation", tags=["investigation"])


class NoteCreate(BaseModel):
    """Payload to attach an XSS-sanitized note to an alert or incident."""

    target_type: str = Field(pattern="^(alert|incident)$")
    target_id: int = Field(ge=1)
    author: str = Field(default="analyst", max_length=120)
    body: str = Field(min_length=1, max_length=4000)
    tags: list[str] = Field(default_factory=list)


class IncidentStatusUpdate(BaseModel):
    """Payload to update incident status or tags."""

    status: str = Field(pattern="^(open|investigating|resolved|false_positive)$")
    tags: list[str] | None = None


def _serialize_incident(inc: Incident) -> dict[str, Any]:
    return {
        "id": inc.id,
        "title": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "confidence": inc.confidence,
        "primary_client": inc.primary_client,
        "entities": inc.entities or [],
        "finding_ids": inc.finding_ids or [],
        "mitre_techniques": inc.mitre_techniques or [],
        "reasons": inc.reasons or [],
        "timeline": inc.timeline or [],
        "tags": inc.tags or [],
        "first_seen": inc.first_seen.isoformat(),
        "last_seen": inc.last_seen.isoformat(),
    }


@router.get("/graph/neighbors")
async def graph_neighbors(
    request: Request,
    node: str | None = Query(default=None),
    hops: int = Query(default=1, ge=1, le=2),
    window_hours: int = Query(default=24, ge=1, le=168),
    min_count: int = Query(default=1, ge=1, le=1000),
    group_etld1: bool = Query(default=True),
    hide_hubs: bool = Query(default=True),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Return bounded relationship graph neighborhood with hub filtering & truncation."""
    settings: Settings = request.app.state.settings
    return await build_graph_neighbors(
        db,
        seed_node=node,
        hops=hops,
        window_hours=window_hours,
        min_count=min_count,
        group_etld1=group_etld1,
        hide_hubs=hide_hubs,
        max_nodes=settings.graph_max_nodes,
        max_edges=settings.graph_max_edges,
    )


@router.get("/passive-dns/domain/{domain}")
async def passive_dns_domain(
    domain: str,
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return passive-DNS resolution history for a domain."""
    return await get_domain_passive_history(db, domain, limit=limit)


@router.get("/passive-dns/ip/{ip_addr}")
async def passive_dns_reverse_ip(
    ip_addr: str,
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """Reverse passive-DNS lookup: IP -> domains seen resolving to it."""
    return await get_reverse_ip_history(db, ip_addr, limit=limit)


@router.get("/time-travel")
async def time_travel(
    request: Request,
    at: str = Query(..., description="ISO-8601 timestamp to inspect"),
    window_minutes: int = Query(default=15, ge=1, le=120),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Return historical activity snapshot at a given moment with retention-boundary check."""
    try:
        target = datetime.fromisoformat(at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid ISO-8601 timestamp in 'at'",
        ) from exc
    settings: Settings = request.app.state.settings
    return await get_time_travel_snapshot(
        db,
        at_time=target,
        window_minutes=window_minutes,
        retention_events_days=settings.retention_events_days,
    )


@router.get("/incidents")
async def list_incidents(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List correlated multi-stage incidents ordered by severity."""
    rows = (
        (
            await db.execute(
                select(Incident).order_by(Incident.severity.desc(), Incident.last_seen.desc())
            )
        )
        .scalars()
        .all()
    )
    return [_serialize_incident(i) for i in rows]


@router.post("/incidents/correlate")
async def trigger_correlation(
    request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Run attack-chain correlation across stored alerts."""
    settings: Settings = request.app.state.settings
    incs = await run_correlation_job(
        db,
        config_path=settings.correlation_config_path,
        mitre_map_path=settings.mitre_map_path,
    )
    return {"incident_count": len(incs), "incidents": [_serialize_incident(i) for i in incs]}


@router.patch("/incidents/{incident_id}")
async def update_incident(
    incident_id: int, payload: IncidentStatusUpdate, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Update incident status and optional analyst tags."""
    inc = (
        await db.execute(select(Incident).where(Incident.id == incident_id))
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    inc.status = payload.status
    if payload.tags is not None:
        inc.tags = [sanitize_note_text(t)[:40] for t in payload.tags[:20]]
    inc.updated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(inc)
    return _serialize_incident(inc)


@router.get("/mitre")
async def mitre_coverage(request: Request) -> dict[str, Any]:
    """Return pinned MITRE ATT&CK metadata, detector mappings, and validation result."""
    settings: Settings = request.app.state.settings
    pinned = load_pinned_mitre()
    mmap = load_mitre_map(settings.mitre_map_path)
    unknown = validate_mitre_map(mmap)
    return {
        "metadata": pinned.get("metadata", {}),
        "techniques": pinned.get("techniques", {}),
        "mappings": mmap,
        "unknown_ids": unknown,
    }


@router.get("/notes")
async def list_notes(
    target_type: str = Query(..., pattern="^(alert|incident)$"),
    target_id: int = Query(..., ge=1),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List XSS-sanitized analyst notes for an alert or incident."""
    rows = (
        (
            await db.execute(
                select(AnalystNote)
                .where(AnalystNote.target_type == target_type, AnalystNote.target_id == target_id)
                .order_by(AnalystNote.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": n.id,
            "target_type": n.target_type,
            "target_id": n.target_id,
            "author": n.author,
            "body_sanitized": n.body_sanitized,
            "tags": n.tags or [],
            "created_at": n.created_at.isoformat(),
        }
        for n in rows
    ]


@router.post("/notes", status_code=status.HTTP_201_CREATED)
async def create_note(payload: NoteCreate, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Store an XSS-sanitized analyst note attached to an alert or incident."""
    safe_body = sanitize_note_text(payload.body)
    safe_author = sanitize_note_text(payload.author)[:120]
    safe_tags = [sanitize_note_text(t)[:40] for t in payload.tags[:15]]
    note = AnalystNote(
        target_type=payload.target_type,
        target_id=payload.target_id,
        author=safe_author,
        body_raw=payload.body,
        body_sanitized=safe_body,
        tags=safe_tags,
    )
    db.add(note)
    await db.commit()
    await db.refresh(note)
    return {
        "id": note.id,
        "target_type": note.target_type,
        "target_id": note.target_id,
        "author": note.author,
        "body_sanitized": note.body_sanitized,
        "tags": note.tags,
        "created_at": note.created_at.isoformat(),
    }
