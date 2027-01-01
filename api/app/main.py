"""FastAPI application entrypoint."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.hardening import SecurityHardeningMiddleware
from app.db.session import AsyncSessionLocal, engine, get_db
from app.detection.leader import LeaderElector
from app.detection.registry import DetectorRegistry
from app.detection.worker import DetectionWorker
from app.routers.ai import router as ai_router
from app.routers.alerts import router as alerts_router
from app.routers.analytics import router as analytics_router
from app.routers.auth import router as auth_router
from app.routers.detectors import router as detectors_router
from app.routers.devices import router as devices_router
from app.routers.events import router as events_router
from app.routers.ingest import router as ingest_router
from app.routers.investigation import router as investigation_router
from app.routers.metrics import router as metrics_router
from app.routers.privacy import router as privacy_router
from app.routers.response import router as response_router
from app.routers.sensors import router as sensors_router
from app.routers.stream import router as stream_router
from app.routers.threat_intel import router as threat_intel_router
from app.routers.views import router as views_router
from app.schemas.health import HealthResponse, VersionResponse
from app.services.ingestion import IngestionService
from app.services.maintenance import MaintenanceScheduler
from app.services.stream import StreamBroadcaster
from app.threat_intel.providers import EnrichmentRegistry


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = settings or get_settings()

    leader_elector = LeaderElector(instance_id=cfg.instance_id or "api-primary")
    stream_broadcaster = StreamBroadcaster()
    detector_registry = DetectorRegistry(config_path=cfg.detection_config_path)
    detection_worker = DetectionWorker(
        session_factory=AsyncSessionLocal,
        registry=detector_registry,
        broadcaster=stream_broadcaster,
        queue_maxsize=cfg.detection_queue_maxsize,
        engine=engine,
        leader_elector=leader_elector,
    )
    ingestion_service = IngestionService(
        session_factory=AsyncSessionLocal,
        queue_maxsize=cfg.ingest_queue_maxsize,
        batch_size=cfg.ingest_batch_size,
        flush_interval_s=cfg.ingest_flush_interval_s,
        broadcaster=stream_broadcaster,
        detection_worker=detection_worker,
    )
    maintenance_scheduler = MaintenanceScheduler(
        session_factory=AsyncSessionLocal,
        interval_s=60.0,
        events_days=cfg.retention_events_days,
        alerts_days=cfg.retention_alerts_days,
        rollups_days=cfg.retention_rollups_days,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
        application.state.ingestion_service.start()
        application.state.detection_worker.start()
        application.state.maintenance_scheduler.start()
        try:
            yield
        finally:
            await application.state.maintenance_scheduler.stop()
            await application.state.detection_worker.stop()
            await application.state.ingestion_service.stop()

    application = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description="API for the DNS Monitoring & Threat Detection Dashboard",
        lifespan=lifespan,
    )
    application.state.settings = cfg
    application.state.stream_broadcaster = stream_broadcaster
    application.state.detector_registry = detector_registry
    application.state.detection_worker = detection_worker
    application.state.ingestion_service = ingestion_service
    application.state.maintenance_scheduler = maintenance_scheduler
    application.state.enrichment_registry = EnrichmentRegistry(cfg)
    application.state.leader_elector = leader_elector

    application.add_middleware(
        SecurityHardeningMiddleware,
        max_request_bytes=cfg.api_max_request_bytes,
        rate_limit_per_minute=cfg.api_rate_limit_per_minute,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(ingest_router)
    application.include_router(metrics_router)
    application.include_router(stream_router)
    application.include_router(analytics_router)
    application.include_router(events_router)
    application.include_router(views_router)
    application.include_router(alerts_router)
    application.include_router(detectors_router)
    application.include_router(devices_router)
    application.include_router(threat_intel_router)
    application.include_router(investigation_router)
    application.include_router(response_router)
    application.include_router(ai_router)
    application.include_router(auth_router)
    application.include_router(sensors_router)
    application.include_router(privacy_router)

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health(db: AsyncSession = Depends(get_db)) -> HealthResponse:
        """Check API liveness and database connectivity."""
        db_status: str = "connected"
        overall: str = "ok"
        try:
            await db.execute(text("SELECT 1"))
        except Exception:
            db_status = "error"
            overall = "degraded"
        return HealthResponse(
            status="ok" if overall == "ok" else "degraded",
            database="connected" if db_status == "connected" else "error",
            service=cfg.app_name,
            version=cfg.app_version,
        )

    @application.get("/version", response_model=VersionResponse, tags=["system"])
    async def version() -> VersionResponse:
        """Return service name, semantic version, and runtime environment."""
        return VersionResponse(
            name=cfg.app_name,
            version=cfg.app_version,
            environment=cfg.api_env,
        )

    return application


app = create_app()
