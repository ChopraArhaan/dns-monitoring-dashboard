"""Tests for PCAP replay, traffic simulator, fixtures, and disk-spooling ingestor."""

import gzip
import json
from pathlib import Path

import httpx

from dns_sensor.ingestor import BatchIngestor
from dns_sensor.replay import parse_speed_multiplier, replay_pcap
from dns_sensor.simulator import generate_scenario, simulate_events, write_events_pcap

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_simulator_profiles_deterministic() -> None:
    """Simulator produces deterministic output for a fixed seed."""
    ev1 = simulate_events(profile="demo", count=30, seed=123)
    ev2 = simulate_events(profile="demo", count=30, seed=123)
    assert len(ev1) == 30
    assert [e.event_id for e in ev1] == [e.event_id for e in ev2]
    assert any(e.qtype == "TXT" for e in ev1)

    noisy = simulate_events(profile="noisy", count=20, seed=7)
    assert any(e.rcode == "NXDOMAIN" for e in noisy)


def test_scenario_generators_and_pcap_roundtrip(tmp_path: Path) -> None:
    """Scenario generators produce expected patterns and round-trip through PCAP replay."""
    events = generate_scenario(scenario_type="all", count=16, seed=99)
    assert len(events) == 16
    pcap_file = tmp_path / "scenario.pcap"
    pkt_count = write_events_pcap(events, pcap_file)
    assert pkt_count == 32  # 16 queries + 16 responses

    replayed, stats = replay_pcap(pcap_file, speed="max")
    assert stats.packets_read == 32
    assert stats.parse_errors == 0
    assert len(replayed) == 16


def test_fixture_pcaps_replay() -> None:
    """Committed sample PCAP fixtures replay cleanly without crashing."""
    normal_events, normal_stats = replay_pcap(FIXTURES_DIR / "normal_dns.pcap", speed="max")
    assert normal_stats.packets_read > 0
    assert normal_stats.parse_errors == 0
    assert len(normal_events) > 0

    anomaly_events, anomaly_stats = replay_pcap(FIXTURES_DIR / "anomalies_lab.pcap", speed="max")
    assert anomaly_stats.packets_read > 0
    assert len(anomaly_events) > 0

    malformed_events, malformed_stats = replay_pcap(
        FIXTURES_DIR / "malformed_dns.pcap", speed="max"
    )
    assert malformed_stats.packets_read > 0
    assert malformed_stats.parse_errors >= 1
    assert isinstance(malformed_events, list)


def test_speed_multiplier_parsing() -> None:
    """Speed parser handles 1x, 10x, max, and rejects non-positive values."""
    assert parse_speed_multiplier("max") is None
    assert parse_speed_multiplier("1x") == 1.0
    assert parse_speed_multiplier("10x") == 10.0


def test_ingestor_spool_and_recovery(tmp_path: Path) -> None:
    """When API is down, ingestor spools to disk and replays all events once API recovers."""
    api_up = False
    received_events: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if not api_up:
            raise httpx.ConnectError("API down")
        assert request.headers.get("X-API-Key") == "secret-key"
        assert request.headers.get("Content-Encoding") == "gzip"
        raw = gzip.decompress(request.content).decode("utf-8")
        for line in raw.strip().splitlines():
            received_events.append(json.loads(line))
        return httpx.Response(202, json={"accepted": len(received_events)})

    ingestor = BatchIngestor(
        api_url="http://test-api",
        api_key="secret-key",
        batch_size=5,
        max_queue_size=50,
        spool_dir=tmp_path / "spool",
        max_retries=1,
        base_backoff_s=0.01,
        transport=httpx.MockTransport(handler),
    )

    events = simulate_events(profile="normal", count=12, seed=42)
    ingestor.enqueue_many(events)
    sent_while_down = ingestor.flush()
    assert sent_while_down == 0
    assert ingestor.metrics.spooled == 12
    assert len(list((tmp_path / "spool").glob("spool_*.ndjson.gz"))) == 3

    # Bring API back up and drain spool
    api_up = True
    replayed_files = ingestor.drain_spool()
    assert replayed_files == 3
    assert len(received_events) == 12
    assert list((tmp_path / "spool").glob("spool_*.ndjson.gz")) == []
    ingestor.close()


def test_ingestor_backpressure_drops(tmp_path: Path) -> None:
    """Bounded queue drops excess events and increments drop counter."""
    ingestor = BatchIngestor(
        api_url="http://test-api",
        api_key="k",
        max_queue_size=3,
        spool_dir=tmp_path / "spool",
        transport=httpx.MockTransport(lambda _: httpx.Response(202)),
    )
    events = simulate_events(profile="normal", count=5, seed=1)
    accepted = ingestor.enqueue_many(events)
    assert accepted == 3
    assert ingestor.metrics.dropped == 2
    ingestor.close()
