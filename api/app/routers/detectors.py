"""Detector registry, allowlist, and blocklist management endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.detection.registry import DetectorRegistry
from app.detection.worker import DetectionWorker
from app.models.brands import ProtectedBrand
from app.models.lists import AllowlistEntry, BlocklistEntry
from app.schemas.alerts import (
    AllowlistCreate,
    AllowlistOut,
    BlocklistImportRequest,
    BlocklistImportResponse,
    DetectorConfigUpdate,
)

router = APIRouter(tags=["detection"])


def _get_registry(request: Request) -> DetectorRegistry:
    return request.app.state.detector_registry  # type: ignore[no-any-return]


def _get_worker(request: Request) -> DetectionWorker:
    return request.app.state.detection_worker  # type: ignore[no-any-return]


@router.get("/api/v1/detectors")
async def list_detectors(
    registry: DetectorRegistry = Depends(_get_registry),
) -> list[dict[str, Any]]:
    """List all registered detectors, enabled state, and config."""
    return registry.list_detectors()


@router.patch("/api/v1/detectors/{detector_id}")
async def update_detector(
    detector_id: str,
    payload: DetectorConfigUpdate,
    registry: DetectorRegistry = Depends(_get_registry),
) -> dict[str, Any]:
    """Enable/disable or update configuration for a detector."""
    det = registry.get_detector(detector_id)
    if det is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detector not found")
    cfg = dict(payload.config)
    if payload.enabled is not None:
        cfg["enabled"] = payload.enabled
    det.configure(cfg)
    return {
        "id": det.metadata.id,
        "enabled": det.enabled,
        "config": det.config,
    }


@router.post("/api/v1/detectors/reload")
async def reload_detectors_config(
    registry: DetectorRegistry = Depends(_get_registry),
) -> dict[str, Any]:
    """Hot-reload detection_rules.yaml from disk."""
    cfg = registry.reload_config()
    return {
        "reloaded": True,
        "cooldown_seconds": cfg.cooldown_seconds,
        "detectors": registry.list_detectors(),
    }


@router.get("/api/v1/allowlist", response_model=list[AllowlistOut])
async def list_allowlist(db: AsyncSession = Depends(get_db)) -> list[AllowlistEntry]:
    """List all DB allowlist entries."""
    rows = (
        (await db.execute(select(AllowlistEntry).order_by(AllowlistEntry.created_at.desc())))
        .scalars()
        .all()
    )
    return list(rows)


@router.post("/api/v1/allowlist", response_model=AllowlistOut, status_code=status.HTTP_201_CREATED)
async def create_allowlist_entry(
    payload: AllowlistCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> AllowlistEntry:
    """Add an allowlist entry and refresh detection worker cache."""
    clean_val = payload.value.strip().lower()
    existing = (
        await db.execute(select(AllowlistEntry).where(AllowlistEntry.value == clean_val))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Entry already allowlisted"
        )

    entry = AllowlistEntry(entry_type=payload.entry_type, value=clean_val, reason=payload.reason)
    db.add(entry)
    await db.commit()
    await db.refresh(entry)
    await _get_worker(request).sync_lists_from_db()
    return entry


@router.delete("/api/v1/allowlist/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_allowlist_entry(
    entry_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Remove an allowlist entry."""
    entry = (
        await db.execute(select(AllowlistEntry).where(AllowlistEntry.id == entry_id))
    ).scalar_one_or_none()
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Allowlist entry not found"
        )
    await db.delete(entry)
    await db.commit()
    await _get_worker(request).sync_lists_from_db()


@router.post("/api/v1/blocklist/import", response_model=BlocklistImportResponse)
async def import_blocklist(
    payload: BlocklistImportRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> BlocklistImportResponse:
    """Import domains from plain-text or hosts-format blocklist feed."""
    domains: list[str] = []
    skipped = 0
    for raw_line in payload.content.splitlines():
        line = raw_line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        parts = line.split()
        dom = (
            parts[1]
            if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::1")  # noqa: S104
            else parts[0]
        )
        dom = dom.strip(".")
        if not dom or "." not in dom or dom in ("localhost", "localhost.localdomain"):
            skipped += 1
            continue
        domains.append(dom)

    unique_domains = list(dict.fromkeys(domains))
    now = datetime.now(UTC)
    if unique_domains:
        bind = db.get_bind()
        dialect = bind.dialect.name if bind is not None else "sqlite"
        rows = [{"domain": d, "source": payload.source, "imported_at": now} for d in unique_domains]
        stmt: Any = (
            pg_insert(BlocklistEntry).values(rows).on_conflict_do_nothing(index_elements=["domain"])
            if dialect == "postgresql"
            else sqlite_insert(BlocklistEntry)
            .values(rows)
            .on_conflict_do_nothing(index_elements=["domain"])
        )
        await db.execute(stmt)
        await db.commit()

    await _get_worker(request).sync_lists_from_db()
    return BlocklistImportResponse(
        source=payload.source,
        imported=len(unique_domains),
        skipped=skipped,
    )


@router.get("/api/v1/brands")
async def list_protected_brands(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    """List protected brand domains monitored for typosquatting and homographs."""
    rows = (
        (await db.execute(select(ProtectedBrand).order_by(ProtectedBrand.created_at.desc())))
        .scalars()
        .all()
    )
    return [
        {"id": b.id, "domain": b.domain, "label": b.label, "created_at": b.created_at.isoformat()}
        for b in rows
    ]


@router.post("/api/v1/brands", status_code=status.HTTP_201_CREATED)
async def add_protected_brand(
    payload: dict[str, str],
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Add a protected brand domain and refresh detection worker cache."""
    domain = str(payload.get("domain", "")).strip(".").lower()
    if not domain or "." not in domain:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Valid domain required")
    existing = (
        await db.execute(select(ProtectedBrand).where(ProtectedBrand.domain == domain))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Brand already exists")

    brand = ProtectedBrand(domain=domain, label=payload.get("label"))
    db.add(brand)
    await db.commit()
    await db.refresh(brand)
    await _get_worker(request).sync_lists_from_db()
    return {
        "id": brand.id,
        "domain": brand.domain,
        "label": brand.label,
        "created_at": brand.created_at.isoformat(),
    }


@router.delete("/api/v1/brands/{brand_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_protected_brand(
    brand_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> None:
    """Remove a protected brand domain."""
    brand = (
        await db.execute(select(ProtectedBrand).where(ProtectedBrand.id == brand_id))
    ).scalar_one_or_none()
    if brand is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Brand not found")
    await db.delete(brand)
    await db.commit()
    await _get_worker(request).sync_lists_from_db()
