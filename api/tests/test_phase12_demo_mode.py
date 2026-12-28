"""Phase 12 tests: demo mode safety refusals and initial secret generation."""

from __future__ import annotations

import pytest

from app.core.demo import generate_initial_secrets, validate_demo_mode


def test_demo_mode_refuses_prod_and_real_ingest() -> None:
    """Demo mode is strictly forbidden in production/staging or with live ingestion."""
    # Allowed in dev without live ingestion
    validate_demo_mode(demo_mode=True, api_env="development", ingest_enabled=False)
    validate_demo_mode(demo_mode=False, api_env="production", ingest_enabled=True)

    with pytest.raises(ValueError, match="production or staging"):
        validate_demo_mode(demo_mode=True, api_env="production")
    with pytest.raises(ValueError, match="production or staging"):
        validate_demo_mode(demo_mode=True, api_env="staging")
    with pytest.raises(ValueError, match="real sensor ingestion"):
        validate_demo_mode(demo_mode=True, api_env="development", ingest_enabled=True)


def test_generate_initial_secrets_meets_strength_minimums() -> None:
    """Generated secrets satisfy production minimum lengths and are unique per call."""
    s1 = generate_initial_secrets()
    s2 = generate_initial_secrets()
    assert len(s1["AUTH_JWT_SECRET"]) >= 32
    assert len(s1["NOTIFICATION_ENCRYPTION_KEY"]) >= 16
    assert len(s1["PSEUDONYMIZE_SECRET"]) >= 16
    assert s1["AUTH_JWT_SECRET"] != s2["AUTH_JWT_SECRET"]
