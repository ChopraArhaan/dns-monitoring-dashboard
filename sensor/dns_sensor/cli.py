"""CLI entrypoint for the DNS sensor (live, replay, simulate, scenario)."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, cast

from dns_sensor.config import SensorSettings
from dns_sensor.ingestor import BatchIngestor
from dns_sensor.pairer import DnsPairer
from dns_sensor.parser import DnsParseError, parse_scapy_packet
from dns_sensor.replay import replay_pcap
from dns_sensor.simulator import generate_scenario, simulate_events, write_events_pcap

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dns_sensor")


def _build_ingestor(settings: SensorSettings) -> BatchIngestor:
    return BatchIngestor(
        api_url=settings.api_url,
        api_key=settings.api_key,
        batch_size=settings.batch_size,
        max_queue_size=settings.max_queue_size,
        spool_dir=Path(settings.spool_dir),
    )


def _run_replay(pcap: Path, speed: str, settings: SensorSettings) -> int:
    events, stats = replay_pcap(pcap, speed=speed, sensor_id=settings.sensor_id)
    ingestor = _build_ingestor(settings)
    try:
        ingestor.enqueue_many(events)
        sent = ingestor.flush()
    finally:
        ingestor.close()
    logger.info(
        "Replay complete: packets=%d parsed=%d errors=%d emitted=%d sent=%d spooled=%d",
        stats.packets_read,
        stats.dns_messages_parsed,
        stats.parse_errors,
        stats.events_emitted,
        sent,
        ingestor.metrics.spooled,
    )
    return 0


def _run_simulate(
    profile: Literal["normal", "noisy", "demo"],
    count: int,
    seed: int,
    output_pcap: Path | None,
    settings: SensorSettings,
) -> int:
    events = simulate_events(
        profile=profile,
        count=count,
        seed=seed,
        start_time=datetime.now(UTC) - timedelta(minutes=5),
    )
    if output_pcap is not None:
        pkt_count = write_events_pcap(events, output_pcap)
        logger.info("Wrote %d packets to %s", pkt_count, output_pcap)
        return 0

    ingestor = _build_ingestor(settings)
    try:
        ingestor.enqueue_many(events)
        sent = ingestor.flush()
    finally:
        ingestor.close()
    logger.info("Simulation (%s) complete: generated=%d sent=%d", profile, len(events), sent)
    return 0


def _run_scenario(
    scenario_type: Literal[
        "tunneling", "dga", "nxdomain", "beaconing", "fast_flux", "rebinding", "typosquat", "all"
    ],
    count: int,
    seed: int,
    output_pcap: Path | None,
    settings: SensorSettings,
) -> int:
    events = generate_scenario(
        scenario_type=scenario_type,
        count=count,
        seed=seed,
        start_time=datetime.now(UTC) - timedelta(minutes=5),
    )
    if output_pcap is not None:
        pkt_count = write_events_pcap(events, output_pcap)
        logger.info("Wrote %d scenario packets to %s", pkt_count, output_pcap)
        return 0

    ingestor = _build_ingestor(settings)
    try:
        ingestor.enqueue_many(events)
        sent = ingestor.flush()
    finally:
        ingestor.close()
    logger.info("Scenario (%s) complete: generated=%d sent=%d", scenario_type, len(events), sent)
    return 0


def _run_live(interface: str, settings: SensorSettings) -> int:
    from scapy.sendrecv import sniff

    pairer = DnsPairer(sensor_id=settings.sensor_id)
    ingestor = _build_ingestor(settings)
    logger.info("Starting live capture on interface=%s (port 53)", interface)

    def _on_packet(pkt: object) -> None:
        try:
            msg = parse_scapy_packet(pkt)  # type: ignore[arg-type]
            if msg is not None:
                events = pairer.process(msg)
                if events:
                    ingestor.enqueue_many(events)
                    if len(events) >= settings.batch_size:
                        ingestor.flush()
        except DnsParseError:
            pass

    try:
        sniff(iface=interface, filter="port 53", prn=_on_packet, store=False)
    except KeyboardInterrupt:
        logger.info("Live capture stopping...")
    finally:
        ingestor.enqueue_many(pairer.flush_all())
        ingestor.flush()
        ingestor.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for dns-sensor."""
    parser = argparse.ArgumentParser(prog="dns-sensor", description="DNS capture & simulation CLI")
    sub = parser.add_subparsers(dest="command")

    p_replay = sub.add_parser("replay", help="Replay a PCAP file")
    p_replay.add_argument("--pcap", required=True, type=Path, help="Path to PCAP file")
    p_replay.add_argument("--speed", default="max", help="Replay speed: 1x, 10x, or max")

    p_sim = sub.add_parser("simulate", help="Generate synthetic DNS traffic")
    p_sim.add_argument("--profile", choices=["normal", "noisy", "demo"], default="normal")
    p_sim.add_argument("--count", type=int, default=50)
    p_sim.add_argument("--seed", type=int, default=42)
    p_sim.add_argument("--output-pcap", type=Path, default=None)

    p_scen = sub.add_parser("scenario", help="Generate safe lab threat scenarios")
    p_scen.add_argument(
        "--type",
        choices=[
            "tunneling",
            "dga",
            "nxdomain",
            "beaconing",
            "fast_flux",
            "rebinding",
            "typosquat",
            "all",
        ],
        default="all",
    )
    p_scen.add_argument("--count", type=int, default=20)
    p_scen.add_argument("--seed", type=int, default=42)
    p_scen.add_argument("--output-pcap", type=Path, default=None)

    p_live = sub.add_parser("live", help="Capture live DNS traffic (Linux CAP_NET_RAW)")
    p_live.add_argument("--interface", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the DNS sensor CLI or default container mode."""
    settings = SensorSettings()
    args = build_parser().parse_args(argv)

    if args.command == "replay":
        return _run_replay(args.pcap, args.speed, settings)
    if args.command == "simulate":
        return _run_simulate(
            cast(Literal["normal", "noisy", "demo"], args.profile),
            args.count,
            args.seed,
            args.output_pcap,
            settings,
        )
    if args.command == "scenario":
        return _run_scenario(
            cast(
                Literal[
                    "tunneling",
                    "dga",
                    "nxdomain",
                    "beaconing",
                    "fast_flux",
                    "rebinding",
                    "typosquat",
                    "all",
                ],
                args.type,
            ),
            args.count,
            args.seed,
            args.output_pcap,
            settings,
        )
    if args.command == "live":
        return _run_live(args.interface or settings.interface, settings)

    # Container default mode driven by SENSOR_MODE
    if settings.mode == "pcap" and settings.pcap_path:
        return _run_replay(Path(settings.pcap_path), settings.pcap_speed, settings)
    if settings.mode == "live":
        return _run_live(settings.interface, settings)

    logger.info("Running default simulator loop (profile=%s)", settings.simulate_profile)
    _run_simulate(settings.simulate_profile, settings.simulate_count, 42, None, settings)
    try:
        while True:
            time.sleep(30)
    except KeyboardInterrupt:
        logger.info("DNS sensor shutting down.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
