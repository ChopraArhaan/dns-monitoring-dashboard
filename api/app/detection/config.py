"""YAML-backed detection configuration with hot-reload support."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class AllowlistConfig(BaseModel):
    """Static allowlist entries loaded from YAML."""

    domains: list[str] = Field(default_factory=list)
    clients: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)


class DetectionConfig(BaseModel):
    """Top-level detection engine configuration."""

    cooldown_seconds: int = 300
    max_state_keys: int = 10_000
    state_ttl_seconds: int = 3600
    allowlist: AllowlistConfig = Field(default_factory=AllowlistConfig)
    detectors: dict[str, dict[str, Any]] = Field(default_factory=dict)


def load_detection_config(path: str | Path) -> DetectionConfig:
    """Load DetectionConfig from YAML file, falling back to defaults if missing."""
    cfg_path = Path(path)
    if not cfg_path.exists():
        return DetectionConfig()
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    return DetectionConfig.model_validate(raw)
