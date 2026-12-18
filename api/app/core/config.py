"""Application settings loaded from environment variables."""

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central configuration for the FastAPI service."""

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
    )

    app_name: str = "dns-monitoring-dashboard"
    app_version: str = "0.1.0"
    api_env: str = "development"
    api_log_level: str = "info"
    api_cors_origins: str = "http://localhost:5173,http://localhost:3000"
    database_url: str = "postgresql+asyncpg://dns_user:change_me_in_prod@localhost:5432/dns_monitor"

    # Ingestion & pipeline
    api_ingest_key: str = "dev-sensor-key-change-me"
    ingest_queue_maxsize: int = 10000
    ingest_batch_size: int = 200
    ingest_flush_interval_s: float = 1.0

    # Retention (days)
    retention_events_days: int = 30
    retention_alerts_days: int = 90
    retention_rollups_days: int = 180

    # Detection engine
    detection_config_path: str = "detection_rules.yaml"
    detection_queue_maxsize: int = 10000

    @field_validator("api_log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        """Normalize and validate log level strings."""
        normalized = value.lower().strip()
        allowed = {"debug", "info", "warning", "error", "critical"}
        if normalized not in allowed:
            raise ValueError(f"api_log_level must be one of {sorted(allowed)}")
        return normalized

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [origin.strip() for origin in self.api_cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
