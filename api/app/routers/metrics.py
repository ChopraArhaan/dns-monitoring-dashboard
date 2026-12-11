"""Pipeline metrics (Prometheus) and status endpoints."""

from fastapi import APIRouter, Depends, Response

from app.routers.ingest import get_ingestion_service
from app.schemas.ingest import PipelineStatusResponse
from app.services.ingestion import IngestionService

router = APIRouter(tags=["observability"])


@router.get("/metrics")
async def prometheus_metrics(
    service: IngestionService = Depends(get_ingestion_service),
) -> Response:
    """Expose Prometheus text-format pipeline metrics."""
    return Response(
        content=service.prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.get("/api/pipeline/status", response_model=PipelineStatusResponse)
async def pipeline_status(
    service: IngestionService = Depends(get_ingestion_service),
) -> PipelineStatusResponse:
    """Return JSON pipeline health, queue depth, and drop/insert counters."""
    return PipelineStatusResponse(**service.status_dict())
