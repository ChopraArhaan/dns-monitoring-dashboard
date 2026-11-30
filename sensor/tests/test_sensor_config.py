"""Unit tests for the DNS sensor configuration and entrypoint."""

from dns_sensor import __version__
from dns_sensor.config import SensorSettings


def test_sensor_version() -> None:
    """Sensor package exposes a semantic version."""
    assert __version__ == "0.1.0"


def test_sensor_settings_defaults() -> None:
    """Default sensor settings use safe simulator mode."""
    settings = SensorSettings()
    assert settings.mode == "simulator"
    assert settings.batch_size == 100
    assert settings.anonymize_ips is False


def test_sensor_settings_env_override(monkeypatch: object) -> None:
    """Environment variables override sensor defaults."""
    import pytest

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    monkeypatch.setenv("SENSOR_MODE", "pcap")
    monkeypatch.setenv("SENSOR_BATCH_SIZE", "250")
    monkeypatch.setenv("SENSOR_ANONYMIZE_IPS", "true")

    settings = SensorSettings()
    assert settings.mode == "pcap"
    assert settings.batch_size == 250
    assert settings.anonymize_ips is True
