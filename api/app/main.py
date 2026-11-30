"""FastAPI application entrypoint."""

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.schemas.health import HealthResponse, VersionResponse


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    cfg = settings or get_settings()

    application = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description="API for the DNS Monitoring & Threat Detection Dashboard",
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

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
