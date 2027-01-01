"""Application settings loaded from environment variables."""

from functools import lru_cache

from pydantic import field_validator, model_validator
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
    retention_profiles_days: int = 90

    # Detection engine
    detection_config_path: str = "detection_rules.yaml"
    detection_queue_maxsize: int = 10000

    # Behavioral profiling & privacy (Phase 6 closure)
    pseudonymize_enabled: bool = False
    pseudonymize_secret: str = ""
    bloom_m_bits: int = 8192
    bloom_k_hashes: int = 5
    bloom_rotate_at_items: int = 800

    # Threat intelligence & enrichment (Phase 7)
    enrichment_cache_ttl_s: int = 86400
    enrichment_neg_cache_ttl_s: int = 3600
    enrichment_timeout_s: float = 5.0
    enrichment_max_bytes: int = 2_000_000
    rdap_enabled: bool = False
    rdap_nrd_days: int = 30
    geoip_db_path: str = ""
    asn_db_path: str = ""
    virustotal_enabled: bool = False
    virustotal_api_key: str = ""
    abuseipdb_enabled: bool = False
    abuseipdb_api_key: str = ""
    reputation_config_path: str = "reputation_weights.yaml"
    hunt_max_window_days: int = 30
    hunt_batch_size: int = 500
    taxii_enabled: bool = False
    taxii_timeout_s: float = 10.0
    taxii_allowed_hosts: str = ""

    # Investigation, passive DNS & correlation (Phase 8)
    retention_passive_dns_days: int = 365
    graph_max_nodes: int = 250
    graph_max_edges: int = 500
    mitre_map_path: str = "mitre_map.yaml"
    correlation_config_path: str = "correlation_rules.yaml"

    # Response, alerting & Step 0.5 admin gate (Phase 9)
    admin_token: str = ""
    notification_encryption_key: str = ""
    blocklist_export_token: str = ""
    auto_block_enabled: bool = False
    auto_block_max_per_day: int = 10

    # Authentication, RBAC & security hardening (Phase 11)
    auth_jwt_secret: str = ""
    auth_bootstrap_token: str = ""
    auth_cookie_secure: bool = False
    auth_enforce_mfa_roles: str = ""
    auth_audit_retention_days: int = 365
    oidc_enabled: bool = False
    oidc_disable_local_login: bool = False
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_redirect_uris: str = ""
    api_max_request_bytes: int = 2_000_000
    api_rate_limit_per_minute: int = 240
    trusted_proxies: str = ""
    sensor_enrollment_token: str = ""
    sensor_clock_skew_max_s: int = 300
    sensor_mtls_enabled: bool = False
    instance_id: str = "api-primary"

    @model_validator(mode="after")
    def validate_prod_secrets_strength(self) -> "Settings":
        """Refuse to start in non-dev mode if core secrets are missing or too short."""
        if self.api_env.lower() in {"production", "prod", "staging"}:
            checks = [
                ("auth_jwt_secret", self.auth_jwt_secret.strip(), 32),
                ("notification_encryption_key", self.notification_encryption_key.strip(), 16),
                ("pseudonymize_secret", self.pseudonymize_secret.strip(), 16),
            ]
            for name, val, min_len in checks:
                if len(val) < min_len:
                    raise ValueError(
                        f"{name} must be at least {min_len} characters when "
                        "api_env is production or staging"
                    )
        return self

    @property
    def trusted_proxies_list(self) -> list[str]:
        """Parse comma-separated trusted proxy CIDRs/IPs."""
        return [p.strip() for p in self.trusted_proxies.split(",") if p.strip()]

    @model_validator(mode="after")
    def validate_admin_token_in_prod(self) -> "Settings":
        """Refuse to start in production/staging without an explicit ADMIN_TOKEN."""
        if self.api_env.lower() in {"production", "prod", "staging"} and not (
            self.admin_token.strip()
        ):
            raise ValueError("admin_token must be set when api_env is production or staging")
        return self

    @model_validator(mode="after")
    def validate_pseudonymize_secret(self) -> "Settings":
        """Fail fast if pseudonymization is enabled without an explicit secret."""
        if self.pseudonymize_enabled and not self.pseudonymize_secret.strip():
            raise ValueError(
                "pseudonymize_secret must be set via environment variable when "
                "pseudonymize_enabled=True"
            )
        return self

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
