"""Alerts list, detail, summary, and triage status workflow endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.alert import Alert
from app.models.lists import AllowlistEntry
from app.schemas.alerts import (
    AlertDetailOut,
    AlertListResponse,
    AlertStatusUpdate,
    AlertSummaryResponse,
    BulkAlertStatusUpdate,
)

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    alert_status: str | None = Query(default=None, alias="status"),
    detector_id: str | None = Query(default=None),
    min_severity: int | None = Query(default=None, ge=0, le=100),
    client_ip: str | None = Query(default=None),
    domain: str | None = Query(default=None),
    sort_by: Literal["last_seen", "severity", "occurrence_count"] = Query(default="last_seen"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> AlertListResponse:
    """List alerts with filtering, sorting, and pagination."""
    stmt = select(Alert)
    if alert_status:
        stmt = stmt.where(Alert.status == alert_status)
    if detector_id:
        stmt = stmt.where(Alert.detector_id == detector_id)
    if min_severity is not None:
        stmt = stmt.where(Alert.severity >= min_severity)
    if client_ip:
        stmt = stmt.where(Alert.client_ip == client_ip)
    if domain:
        stmt = stmt.where(Alert.domain == domain.strip(".").lower())

    order_col: Any = {
        "last_seen": Alert.last_seen.desc(),
        "severity": Alert.severity.desc(),
        "occurrence_count": Alert.occurrence_count.desc(),
    }[sort_by]

    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = int((await db.execute(count_stmt)).scalar_one() or 0)
    rows = (await db.execute(stmt.order_by(order_col).limit(limit).offset(offset))).scalars().all()
    return AlertListResponse(
        items=[AlertDetailOut.model_validate(a) for a in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=AlertSummaryResponse)
async def alerts_summary(db: AsyncSession = Depends(get_db)) -> AlertSummaryResponse:
    """Return open alert counts and highest active severity for the Overview widget."""
    rows = (
        await db.execute(select(Alert.status, func.count(Alert.id)).group_by(Alert.status))
    ).all()
    by_status = {str(st): int(cnt) for st, cnt in rows}
    total_open = by_status.get("new", 0) + by_status.get("investigating", 0)

    max_sev = (
        await db.execute(
            select(func.max(Alert.severity)).where(Alert.status.in_(["new", "investigating"]))
        )
    ).scalar_one()

    return AlertSummaryResponse(
        total_open=total_open,
        highest_severity=int(max_sev or 0),
        by_status=by_status,
    )


@router.get("/{alert_id}", response_model=AlertDetailOut)
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)) -> AlertDetailOut:
    """Get full explainable alert details by ID."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return AlertDetailOut.model_validate(alert)


@router.patch("/{alert_id}/status", response_model=AlertDetailOut)
async def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> AlertDetailOut:
    """Update alert status, record triage actor/time, and optionally allowlist."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    now = datetime.now(UTC)
    alert.status = payload.status
    alert.updated_by = payload.updated_by
    alert.updated_at = now

    if payload.status == "false_positive" and payload.add_to_allowlist:
        val = alert.domain if payload.allowlist_target == "domain" else alert.client_ip
        if val:
            bind = db.get_bind()
            dialect = bind.dialect.name if bind is not None else "sqlite"
            values = {
                "entry_type": payload.allowlist_target,
                "value": val.strip().lower(),
                "reason": f"Marked false positive on alert #{alert.id}",
                "created_at": now,
            }
            stmt: Any = (
                pg_insert(AllowlistEntry)
                .values(values)
                .on_conflict_do_nothing(index_elements=["value"])
                if dialect == "postgresql"
                else sqlite_insert(AllowlistEntry)
                .values(values)
                .on_conflict_do_nothing(index_elements=["value"])
            )
            await db.execute(stmt)

    await db.commit()
    await db.refresh(alert)

    worker = getattr(request.app.state, "detection_worker", None)
    if worker is not None and payload.add_to_allowlist:
        await worker.sync_lists_from_db()

    return AlertDetailOut.model_validate(alert)


@router.post("/bulk-status")
async def bulk_update_alert_status(
    payload: BulkAlertStatusUpdate,
    db: AsyncSession = Depends(get_db),
) -> dict[str, int]:
    """Update status for multiple alerts in one request."""
    now = datetime.now(UTC)
    rows = (await db.execute(select(Alert).where(Alert.id.in_(payload.alert_ids)))).scalars().all()
    for alert in rows:
        alert.status = payload.status
        alert.updated_by = payload.updated_by
        alert.updated_at = now
    await db.commit()
    return {"updated": len(rows)}
