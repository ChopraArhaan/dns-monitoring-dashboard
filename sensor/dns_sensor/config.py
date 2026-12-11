"""Configuration for the DNS sensor process."""

import tempfile
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class SensorSettings(BaseSettings):
    """Environment-driven settings for the isolated DNS sensor."""

    model_config = SettingsConfigDict(
        env_prefix="SENSOR_",
        env_file=".env",
        extra="ignore",
    )

    mode: Literal["live", "pcap", "simulator"] = "simulator"
    interface: str = "eth0"
    pcap_path: str | None = None
    pcap_speed: str = "max"
    simulate_profile: Literal["normal", "noisy", "demo"] = "demo"
    simulate_count: int = 50
    api_url: str = "http://localhost:8000"
    api_key: str = "dev-sensor-key-change-me"
    batch_size: int = 100
    max_queue_size: int = 10000
    spool_dir: str = str(Path(tempfile.gettempdir()) / "dns_sensor_spool")
    anonymize_ips: bool = False
    sensor_id: str = "local-sensor"
