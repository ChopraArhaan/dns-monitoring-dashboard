"""Tests for Pydantic application settings."""

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings


def test_settings_defaults() -> None:
    """Default settings populate expected app metadata and CORS list."""
    settings = Settings()
    assert settings.app_name == "dns-monitoring-dashboard"
    assert settings.api_log_level == "info"
    assert settings.cors_origins_list == ["http://localhost:5173", "http://localhost:3000"]


def test_settings_invalid_log_level() -> None:
    """Invalid log levels raise a validation error."""
    with pytest.raises(ValidationError):
        Settings(api_log_level="verbose")


def test_settings_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """Environment variables override defaults cleanly."""
    monkeypatch.setenv("API_ENV", "production")
    monkeypatch.setenv("ADMIN_TOKEN", "prod-test-token")
    monkeypatch.setenv("AUTH_JWT_SECRET", "prod-jwt-secret-at-least-32-bytes-long")
    monkeypatch.setenv("NOTIFICATION_ENCRYPTION_KEY", "prod-enc-key-16b")
    monkeypatch.setenv("PSEUDONYMIZE_SECRET", "prod-pseudo-16bb")
    monkeypatch.setenv("API_LOG_LEVEL", "WARNING")
    monkeypatch.setenv("API_CORS_ORIGINS", "https://dns.example.com, https://admin.example.com")

    get_settings.cache_clear()
    settings = get_settings()
    assert settings.api_env == "production"
    assert settings.api_log_level == "warning"
    assert settings.cors_origins_list == [
        "https://dns.example.com",
        "https://admin.example.com",
    ]
    get_settings.cache_clear()
