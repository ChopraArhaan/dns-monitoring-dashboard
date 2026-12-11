"""Authenticated ingestion endpoints for DNS sensor batches."""

from __future__ import annotations

import gzip
import json
import secrets
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.schemas.ingest import DnsEventIngestItem, IngestResponse
from app.services.ingestion import IngestionService

router = APIRouter(prefix="/api/v1/ingest", tags=["ingestion"])


def get_ingestion_service(request: Request) -> IngestionService:
    """Retrieve the app-level IngestionService from FastAPI state."""
    return request.app.state.ingestion_service  # type: ignore[no-any-return]


def verify_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Validate sensor API key using constant-time comparison."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    if not x_api_key or not secrets.compare_digest(x_api_key, settings.api_ingest_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key",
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

    validated: list[dict[str, Any]] = []
    for item in raw_items:
        model = DnsEventIngestItem.model_validate(item)
        data = model.model_dump()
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
