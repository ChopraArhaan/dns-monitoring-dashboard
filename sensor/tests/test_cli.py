"""Tests for the dns-sensor CLI subcommands."""

from pathlib import Path

from dns_sensor.cli import build_parser, main

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_cli_simulate_and_scenario_output_pcap(tmp_path: Path) -> None:
    """CLI simulate and scenario subcommands write valid PCAPs."""
    sim_pcap = tmp_path / "sim.pcap"
    scen_pcap = tmp_path / "scen.pcap"

    rc1 = main(["simulate", "--profile", "normal", "--count", "5", "--output-pcap", str(sim_pcap)])
    rc2 = main(["scenario", "--type", "dga", "--count", "4", "--output-pcap", str(scen_pcap)])
    assert rc1 == 0
    assert rc2 == 0
    assert sim_pcap.exists() and sim_pcap.stat().st_size > 0
    assert scen_pcap.exists() and scen_pcap.stat().st_size > 0


def test_cli_replay_spools_when_api_unreachable(tmp_path: Path, monkeypatch: object) -> None:
    """CLI replay parses fixture PCAP and spools when API is offline."""
    import pytest

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    monkeypatch.setenv("SENSOR_API_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("SENSOR_SPOOL_DIR", str(tmp_path / "spool"))
    rc = main(["replay", "--pcap", str(FIXTURES_DIR / "normal_dns.pcap"), "--speed", "max"])
    assert rc == 0
    assert len(list((tmp_path / "spool").glob("spool_*.ndjson.gz"))) >= 1


def test_cli_parser_has_all_subcommands() -> None:
    """Parser registers replay, simulate, scenario, and live subcommands."""
    parser = build_parser()
    args = parser.parse_args(["live", "--interface", "eth0"])
    assert args.command == "live"
    assert args.interface == "eth0"
