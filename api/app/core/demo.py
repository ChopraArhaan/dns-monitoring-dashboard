"""Demo mode safety guard and secrets-generation helper (Phase 12 #43)."""

from __future__ import annotations

import secrets


def validate_demo_mode(*, demo_mode: bool, api_env: str, ingest_enabled: bool = False) -> None:
    """Refuse to start demo mode alongside production/staging or real sensor ingestion."""
    if not demo_mode:
        return
    if api_env.lower() in {"production", "prod", "staging"}:
        raise ValueError("DEMO_MODE=true is forbidden when api_env is production or staging")
    if ingest_enabled:
        raise ValueError("DEMO_MODE=true is forbidden when real sensor ingestion is enabled")


def generate_initial_secrets() -> dict[str, str]:
    """Generate cryptographically strong initial environment secrets for `init-secrets`."""
    return {
        "AUTH_JWT_SECRET": secrets.token_urlsafe(36),
        "AUTH_BOOTSTRAP_TOKEN": secrets.token_urlsafe(24),
        "NOTIFICATION_ENCRYPTION_KEY": secrets.token_urlsafe(24),
        "PSEUDONYMIZE_SECRET": secrets.token_urlsafe(24),
        "SENSOR_ENROLLMENT_TOKEN": secrets.token_urlsafe(24),
    }
