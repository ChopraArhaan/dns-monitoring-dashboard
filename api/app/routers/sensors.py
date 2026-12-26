"""Phase 11 remote multi-sensor enrollment, heartbeat, spoof/replay guards & leader status."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.rbac import mark_public, require_permission
from app.auth.tokens import generate_opaque_token, sha256_hex
from app.core.config import Settings
from app.db.session import get_db
from app.models.sensors import SensorRegistration, SensorReplayNonce

router = APIRouter(prefix="/api/v1/sensors", tags=["sensors"])


class SensorEnrollRequest(BaseModel):
    """Enroll a remote sensor using the one-time enrollment token."""

    enrollment_token: str = Field(min_length=8, max_length=256)
    sensor_id: str = Field(min_length=2, max_length=80, pattern="^[a-zA-Z0-9._-]+$")
    site_label: str = Field(default="default", min_length=1, max_length=64)
    version: str = Field(default="unknown", max_length=32)


class SensorHeartbeatRequest(BaseModel):
    """Sensor health heartbeat with replay nonce and timestamp skew detection."""

    sensor_id: str = Field(min_length=2, max_length=80)
    timestamp_unix: float
    nonce: str = Field(min_length=8, max_length=128)
    spool_depth: int = Field(default=0, ge=0)
    drop_count: int = Field(default=0, ge=0)
    version: str = Field(default="unknown", max_length=32)


@router.post("/enroll", status_code=status.HTTP_201_CREATED)
@mark_public
async def enroll_sensor(
    payload: SensorEnrollRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Issue a per-sensor ingest-only API key (shown once, stored SHA-256 hashed)."""
    settings: Settings = request.app.state.settings
    expected = settings.sensor_enrollment_token.strip()
    if not expected or not hmac.compare_digest(payload.enrollment_token.strip(), expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Invalid enrollment token"
        )
    existing = (
        await db.execute(
            select(SensorRegistration).where(SensorRegistration.sensor_id == payload.sensor_id)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Sensor already enrolled")

    raw_key, key_hash = generate_opaque_token(32)
    reg = SensorRegistration(
        sensor_id=payload.sensor_id,
        site_label=payload.site_label,
        api_key_hash=key_hash,
        key_last4=f"****{raw_key[-4:]}",
        version=payload.version,
        last_ip=request.client.host if request.client else "",
        last_seen_at=datetime.now(UTC),
    )
    db.add(reg)
    await db.commit()
    return {
        "sensor_id": reg.sensor_id,
        "site_label": reg.site_label,
        "api_key": raw_key,
        "key_last4": reg.key_last4,
        "scope": "ingest:write",
    }


@router.post("/heartbeat")
@mark_public
async def sensor_heartbeat(
    payload: SensorHeartbeatRequest,
    request: Request,
    x_sensor_key: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Authenticated sensor heartbeat enforcing identity binding, clock skew & replay protection."""
    if not x_sensor_key.strip():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing sensor key")
    key_hash = sha256_hex(x_sensor_key.strip())
    reg = (
        await db.execute(
            select(SensorRegistration).where(SensorRegistration.api_key_hash == key_hash)
        )
    ).scalar_one_or_none()
    if reg is None or reg.revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked sensor key"
        )
    # Reject spoofed sensor_id
    if payload.sensor_id != reg.sensor_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Spoofed sensor_id does not match authenticated sensor key",
        )
    settings: Settings = request.app.state.settings
    now = datetime.now(UTC)
    skew_s = now.timestamp() - payload.timestamp_unix
    if abs(skew_s) > settings.sensor_clock_skew_max_s:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Clock skew exceeds {settings.sensor_clock_skew_max_s}s limit",
        )
    # Replay nonce check
    dup = (
        await db.execute(
            select(SensorReplayNonce).where(
                SensorReplayNonce.sensor_id == reg.sensor_id,
                SensorReplayNonce.nonce == payload.nonce,
            )
        )
    ).scalar_one_or_none()
    if dup is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Replayed nonce rejected")

    db.add(SensorReplayNonce(sensor_id=reg.sensor_id, nonce=payload.nonce))
    reg.last_seen_at = now
    reg.last_ip = request.client.host if request.client else ""
    reg.spool_depth = payload.spool_depth
    reg.drop_count = payload.drop_count
    reg.clock_skew_ms = int(skew_s * 1000)
    reg.version = payload.version
    await db.commit()
    return {"status": "ok", "sensor_id": reg.sensor_id, "clock_skew_ms": reg.clock_skew_ms}


@router.get("/")
async def list_sensors(
    actor: dict[str, Any] = Depends(require_permission("events:read")),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List sensor health metrics (silent flag if >120s since last heartbeat)."""
    now = datetime.now(UTC)
    rows = (
        (await db.execute(select(SensorRegistration).order_by(SensorRegistration.sensor_id.asc())))
        .scalars()
        .all()
    )
    out: list[dict[str, Any]] = []
    for s in rows:
        ls = (
            s.last_seen_at.replace(tzinfo=UTC)
            if (s.last_seen_at and s.last_seen_at.tzinfo is None)
            else s.last_seen_at
        )
        silent = ls is None or (now - ls).total_seconds() > 120
        out.append(
            {
                "sensor_id": s.sensor_id,
                "site_label": s.site_label,
                "key_last4": s.key_last4,
                "revoked": s.revoked,
                "version": s.version,
                "last_ip": s.last_ip,
                "spool_depth": s.spool_depth,
                "drop_count": s.drop_count,
                "clock_skew_ms": s.clock_skew_ms,
                "silent": silent,
            }
        )
    return out


@router.post("/{sensor_id}/revoke")
async def revoke_sensor(
    sensor_id: str,
    actor: dict[str, Any] = Depends(require_permission("sensors:manage")),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Immediately revoke a sensor's API key."""
    reg = (
        await db.execute(
            select(SensorRegistration).where(SensorRegistration.sensor_id == sensor_id)
        )
    ).scalar_one_or_none()
    if reg is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sensor not found")
    reg.revoked = True
    await db.commit()
    return {"status": "revoked", "sensor_id": sensor_id}


@router.get("/leader-status")
@mark_public
async def get_leader_status(request: Request) -> dict[str, Any]:
    """Return current worker leader-election status and fencing token."""
    elector = getattr(request.app.state, "leader_elector", None)
    if elector is None:
        return {"instance_id": "single", "is_leader": True, "fencing_token": 1}
    st = elector.status()
    return {
        "instance_id": st.instance_id,
        "is_leader": st.is_leader,
        "fencing_token": st.fencing_token,
        "acquired_at": st.acquired_at,
    }
