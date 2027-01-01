"""Authenticated ingestion endpoints for DNS sensor batches."""

from __future__ import annotations

import gzip
import json
import secrets
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.tokens import sha256_hex
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.sensors import SensorRegistration
from app.schemas.ingest import DnsEventIngestItem, IngestResponse
from app.services.ingestion import IngestionService

router = APIRouter(prefix="/api/v1/ingest", tags=["ingestion"])


def get_ingestion_service(request: Request) -> IngestionService:
    """Retrieve the app-level IngestionService from FastAPI state."""
    return request.app.state.ingestion_service  # type: ignore[no-any-return]


async def verify_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    x_sensor_key: str | None = Header(default=None, alias="X-Sensor-Key"),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Validate per-sensor enrolled key (preferred) or legacy static API_INGEST_KEY."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()

    # 1. Per-sensor enrolled key via X-Sensor-Key (preferred multi-sensor path)
    if x_sensor_key and x_sensor_key.strip():
        key_hash = sha256_hex(x_sensor_key.strip())
        reg = (
            await db.execute(
                select(SensorRegistration).where(SensorRegistration.api_key_hash == key_hash)
            )
        ).scalar_one_or_none()
        if reg is None or reg.revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked sensor key",
            )
        reg.last_seen_at = datetime.now(UTC)
        reg.last_ip = request.client.host if request.client else ""
        await db.commit()
        request.state.authenticated_sensor_id = reg.sensor_id
        return

    # 2. Legacy static API_INGEST_KEY (deprecated; retained for backwards compat)
    if x_api_key and secrets.compare_digest(x_api_key, settings.api_ingest_key):
        request.state.auth_deprecation = "static-api-ingest-key-deprecated"
        return

    # 3. Also accept enrolled sensor key supplied in X-API-Key header
    if x_api_key and x_api_key.strip():
        key_hash = sha256_hex(x_api_key.strip())
        reg = (
            await db.execute(
                select(SensorRegistration).where(SensorRegistration.api_key_hash == key_hash)
            )
        ).scalar_one_or_none()
        if reg is not None:
            if reg.revoked:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or revoked sensor key",
                )
            reg.last_seen_at = datetime.now(UTC)
            reg.last_ip = request.client.host if request.client else ""
            await db.commit()
            request.state.authenticated_sensor_id = reg.sensor_id
            return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing X-API-Key / X-Sensor-Key",
    )


@router.post(
    "/events",
    response_model=IngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_api_key)],
)
async def ingest_events(
    request: Request,
    service: IngestionService = Depends(get_ingestion_service),
) -> IngestResponse:
    """Ingest a batch of DNS events (JSON array or gzipped NDJSON)."""
    raw_body = await request.body()
    if request.headers.get("Content-Encoding", "").lower() == "gzip":
        try:
            raw_body = gzip.decompress(raw_body)
        except OSError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid gzip payload",
            ) from exc

    text_body = raw_body.decode("utf-8", errors="replace").strip()
    if not text_body:
        return IngestResponse(accepted=0, dropped=0, queue_depth=service.queue_depth)

    content_type = request.headers.get("Content-Type", "").lower()
    raw_items: list[Any] = []
    try:
        if "ndjson" in content_type or not text_body.startswith("["):
            for line in text_body.splitlines():
                line = line.strip()
                if line:
                    raw_items.append(json.loads(line))
        else:
            parsed = json.loads(text_body)
            raw_items = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Malformed JSON/NDJSON payload: {exc}",
        ) from exc

    auth_sensor_id: str | None = getattr(request.state, "authenticated_sensor_id", None)
    validated: list[dict[str, Any]] = []
    for item in raw_items:
        model = DnsEventIngestItem.model_validate(item)
        data = model.model_dump()
        if auth_sensor_id is not None and data["sensor_id"] != auth_sensor_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Spoofed sensor_id does not match authenticated sensor key",
            )
        if not data["qname_norm"]:
            data["qname_norm"] = data["qname"].strip().rstrip(".").lower()
        if not data["qname_raw"]:
            data["qname_raw"] = data["qname"]
        validated.append(data)

    accepted, dropped = service.enqueue_batch(validated)
    return IngestResponse(
        accepted=accepted,
        dropped=dropped,
        queue_depth=service.queue_depth,
    )
