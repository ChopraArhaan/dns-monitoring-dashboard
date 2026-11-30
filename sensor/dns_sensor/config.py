"""Configuration for the DNS sensor process."""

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
    api_url: str = "http://localhost:8000"
    batch_size: int = 100
    anonymize_ips: bool = False
