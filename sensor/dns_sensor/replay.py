"""PCAP replay reader preserving timestamps and pairing queries/responses."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.utils import rdpcap

from dns_sensor.models import DnsEventPayload
from dns_sensor.pairer import DnsPairer
from dns_sensor.parser import DnsParseError, parse_scapy_packet
from dns_sensor.tcp_reassembly import TcpDnsReassembler


@dataclass
class ReplayStats:
    """Counters collected during PCAP replay."""

    packets_read: int = 0
    dns_messages_parsed: int = 0
    parse_errors: int = 0
    events_emitted: int = 0


def parse_speed_multiplier(speed: str) -> float | None:
    """Parse speed strings like '1x', '10x', or 'max' (None = no sleep)."""
    normalized = speed.strip().lower()
    if normalized == "max":
        return None
    if normalized.endswith("x"):
        val = float(normalized[:-1])
        if val <= 0:
            raise ValueError("Speed multiplier must be positive")
        return val
    val = float(normalized)
    if val <= 0:
        raise ValueError("Speed multiplier must be positive")
    return val


def replay_pcap(
    pcap_path: Path,
    *,
    speed: str = "max",
    sensor_id: str = "pcap-replay",
) -> tuple[list[DnsEventPayload], ReplayStats]:
    """Read a PCAP file, parse UDP/TCP DNS packets, and return paired events."""
    multiplier = parse_speed_multiplier(speed)
    packets = rdpcap(str(pcap_path))
    pairer = DnsPairer(sensor_id=sensor_id)
    reassembler = TcpDnsReassembler()
    stats = ReplayStats()
    events: list[DnsEventPayload] = []

    prev_ts: float | None = None

    for pkt in packets:
        stats.packets_read += 1
        pkt_ts = float(pkt.time) if hasattr(pkt, "time") else None
        if multiplier is not None and prev_ts is not None and pkt_ts is not None:
            delta = pkt_ts - prev_ts
            if delta > 0:
                time.sleep(min(delta / multiplier, 2.0))
        if pkt_ts is not None:
            prev_ts = pkt_ts

        try:
            if pkt.haslayer(TCP) and (pkt[TCP].sport == 53 or pkt[TCP].dport == 53):
                src_ip = (
                    str(pkt[IP].src)
                    if pkt.haslayer(IP)
                    else (str(pkt[IPv6].src) if pkt.haslayer(IPv6) else "0.0.0.0")  # noqa: S104
                )
                dst_ip = (
                    str(pkt[IP].dst)
                    if pkt.haslayer(IP)
                    else (str(pkt[IPv6].dst) if pkt.haslayer(IPv6) else "0.0.0.0")  # noqa: S104
                )
                ts = datetime.fromtimestamp(pkt_ts, tz=UTC) if pkt_ts else datetime.now(UTC)
                msgs = reassembler.feed(
                    src_ip=src_ip,
                    src_port=int(pkt[TCP].sport),
                    dst_ip=dst_ip,
                    dst_port=int(pkt[TCP].dport),
                    data=bytes(pkt[TCP].payload),
                    timestamp=ts,
                )
                for msg in msgs:
                    stats.dns_messages_parsed += 1
                    events.extend(pairer.process(msg))
            else:
                parsed_msg = parse_scapy_packet(pkt)
                if parsed_msg is not None:
                    stats.dns_messages_parsed += 1
                    events.extend(pairer.process(parsed_msg))
        except DnsParseError:
            stats.parse_errors += 1

    events.extend(pairer.flush_all())
    stats.events_emitted = len(events)
    return events, stats
