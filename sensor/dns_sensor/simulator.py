"""Deterministic synthetic DNS traffic and safe lab scenario generators."""

from __future__ import annotations

import random
import string
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.packet import Packet
from scapy.utils import wrpcap

from dns_sensor.models import DnsEventPayload

POPULAR_DOMAINS = [
    "google.com",
    "github.com",
    "cloudflare.com",
    "wikipedia.org",
    "microsoft.com",
    "python.org",
    "stackoverflow.com",
    "amazon.com",
    "netflix.com",
    "fastly.net",
]

CLIENTS = [
    "192.168.1.10",
    "192.168.1.15",
    "192.168.1.22",
    "192.168.1.35",
    "10.0.0.50",
]

QTYPES = ["A", "AAAA", "HTTPS", "TXT", "MX", "CNAME"]


def _base_event(
    *,
    ts: datetime,
    client_ip: str,
    qname: str,
    qtype: str,
    rcode: str,
    txid: int,
    latency_ms: float,
    answers: list[dict[str, object]],
    seq: int,
    sensor_id: str = "simulator",
) -> DnsEventPayload:
    qname_norm = qname.strip().rstrip(".").lower()
    return DnsEventPayload(
        event_id=DnsEventPayload.build_event_id(
            ts, client_ip, qname_norm, qtype, txid, "paired", seq
        ),
        timestamp=ts,
        client_ip=client_ip,
        client_port=40000 + (seq % 20000),
        server_ip="8.8.8.8",
        server_port=53,
        qname=qname_norm,
        qname_raw=qname,
        qname_norm=qname_norm,
        qtype=qtype,
        rcode=rcode,
        txid=txid,
        protocol="UDP",
        latency_ms=round(latency_ms, 2),
        answers=answers,
        flags={"qr": True, "aa": False, "tc": False, "rd": True, "ra": True},
        packet_size=84,
        ttl_min=300 if answers else None,
        status="paired",
        sensor_id=sensor_id,
    )


def simulate_events(
    *,
    profile: Literal["normal", "noisy", "demo"] = "normal",
    count: int = 100,
    seed: int = 42,
    start_time: datetime | None = None,
) -> list[DnsEventPayload]:
    """Generate deterministic synthetic DNS events for a given profile."""
    rng = random.Random(seed)  # noqa: S311
    base_ts = start_time or datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
    events: list[DnsEventPayload] = []

    for i in range(count):
        ts = base_ts + timedelta(milliseconds=i * rng.randint(50, 400))
        client = rng.choice(CLIENTS)
        txid = rng.randint(1000, 65000)

        if profile == "demo" and i % 15 == 0:
            # Mix in a small fraction of lab anomalies
            sub = "".join(rng.choices(string.ascii_lowercase + string.digits, k=36))
            domain = f"{sub}.tunnel-lab.example.invalid"
            events.append(
                _base_event(
                    ts=ts,
                    client_ip=client,
                    qname=domain,
                    qtype="TXT",
                    rcode="NOERROR",
                    txid=txid,
                    latency_ms=rng.uniform(15.0, 60.0),
                    answers=[{"rtype": "TXT", "value": "ok", "ttl": 60}],
                    seq=i,
                )
            )
            continue

        if profile == "noisy" and i % 4 == 0:
            domain = f"nonexistent-{rng.randint(1000, 9999)}.example.invalid"
            events.append(
                _base_event(
                    ts=ts,
                    client_ip=client,
                    qname=domain,
                    qtype="A",
                    rcode="NXDOMAIN",
                    txid=txid,
                    latency_ms=rng.uniform(4.0, 25.0),
                    answers=[],
                    seq=i,
                )
            )
            continue

        domain = rng.choice(POPULAR_DOMAINS)
        qtype = rng.choices(["A", "AAAA", "TXT", "MX"], weights=[60, 25, 10, 5])[0]
        ans = (
            [{"rtype": "A", "value": f"93.184.216.{rng.randint(1, 250)}", "ttl": 300}]
            if qtype == "A"
            else []
        )
        events.append(
            _base_event(
                ts=ts,
                client_ip=client,
                qname=domain,
                qtype=qtype,
                rcode="NOERROR",
                txid=txid,
                latency_ms=rng.uniform(2.0, 35.0),
                answers=ans,
                seq=i,
            )
        )

    return events


def generate_scenario(
    *,
    scenario_type: Literal[
        "tunneling", "dga", "nxdomain", "beaconing", "fast_flux", "rebinding", "typosquat", "all"
    ] = "all",
    count: int = 20,
    seed: int = 42,
    start_time: datetime | None = None,
) -> list[DnsEventPayload]:
    """Generate safe, lab-only DNS anomaly scenario events for testing detectors."""
    rng = random.Random(seed)  # noqa: S311
    base_ts = start_time or datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    events: list[DnsEventPayload] = []
    modes = (
        ["tunneling", "dga", "nxdomain", "beaconing", "fast_flux", "rebinding", "typosquat"]
        if scenario_type == "all"
        else [scenario_type]
    )

    for i in range(count):
        mode = modes[i % len(modes)]
        txid = 20000 + i

        if mode == "tunneling":
            ts = base_ts + timedelta(milliseconds=i * 150)
            payload_hex = "".join(rng.choices("0123456789abcdef", k=48))
            qname = f"{payload_hex[:24]}.{payload_hex[24:]}.exfil-sim.example.invalid"
            events.append(
                _base_event(
                    ts=ts,
                    client_ip="192.168.1.99",
                    qname=qname,
                    qtype="TXT",
                    rcode="NOERROR",
                    txid=txid,
                    latency_ms=18.5,
                    answers=[{"rtype": "TXT", "value": "ack", "ttl": 0}],
                    seq=i,
                )
            )
        elif mode == "dga":
            ts = base_ts + timedelta(milliseconds=i * 250)
            label = "".join(rng.choices(string.ascii_lowercase + string.digits, k=16))
            qname = f"{label}.top"
            events.append(
                _base_event(
                    ts=ts,
                    client_ip="192.168.1.77",
                    qname=qname,
                    qtype="A",
                    rcode="NXDOMAIN",
                    txid=txid,
                    latency_ms=12.0,
                    answers=[],
                    seq=i,
                )
            )
        elif mode == "nxdomain":
            ts = base_ts + timedelta(milliseconds=i * 50)
            qname = f"burst-{i}-{rng.randint(100, 999)}.example.invalid"
            events.append(
                _base_event(
                    ts=ts,
                    client_ip="192.168.1.88",
                    qname=qname,
                    qtype="A",
                    rcode="NXDOMAIN",
                    txid=txid,
                    latency_ms=6.5,
                    answers=[],
                    seq=i,
                )
            )
        elif mode == "fast_flux":
            ts = base_ts + timedelta(seconds=i * 2)
            events.append(
                _base_event(
                    ts=ts,
                    client_ip="192.168.1.55",
                    qname="flux-sim.example.invalid",
                    qtype="A",
                    rcode="NOERROR",
                    txid=txid,
                    latency_ms=11.0,
                    answers=[{"rtype": "A", "value": f"198.51.100.{(i % 200) + 1}", "ttl": 30}],
                    seq=i,
                )
            )
        elif mode == "rebinding":
            ts = base_ts + timedelta(seconds=i)
            events.append(
                _base_event(
                    ts=ts,
                    client_ip="192.168.1.56",
                    qname="rebind-sim.example.com",
                    qtype="A",
                    rcode="NOERROR",
                    txid=txid,
                    latency_ms=9.0,
                    answers=[{"rtype": "A", "value": "127.0.0.1", "ttl": 5}],
                    seq=i,
                )
            )
        elif mode == "typosquat":
            ts = base_ts + timedelta(seconds=i)
            events.append(
                _base_event(
                    ts=ts,
                    client_ip="192.168.1.57",
                    qname="xn--pple-43d.com",
                    qtype="A",
                    rcode="NOERROR",
                    txid=txid,
                    latency_ms=10.0,
                    answers=[{"rtype": "A", "value": "203.0.113.42", "ttl": 120}],
                    seq=i,
                )
            )
        else:  # beaconing: regular 5s interval with tiny jitter
            ts = base_ts + timedelta(seconds=i * 5, milliseconds=rng.randint(-40, 40))
            events.append(
                _base_event(
                    ts=ts,
                    client_ip="192.168.1.66",
                    qname="beacon-sim.example.invalid",
                    qtype="A",
                    rcode="NOERROR",
                    txid=txid,
                    latency_ms=14.2,
                    answers=[{"rtype": "A", "value": "203.0.113.10", "ttl": 60}],
                    seq=i,
                )
            )

    return events


def write_events_pcap(events: list[DnsEventPayload], output_path: Path) -> int:
    """Serialize synthetic DnsEventPayload items into a real Scapy PCAP file."""
    packets: list[Packet] = []
    for ev in events:
        txid = ev.txid or 1234
        sport = ev.client_port or 45000
        dport = ev.server_port or 53
        server_ip = ev.server_ip or "8.8.8.8"
        q_time = ev.timestamp.timestamp()

        qry = (
            IP(src=ev.client_ip, dst=server_ip)
            / UDP(sport=sport, dport=dport)
            / DNS(id=txid, qr=0, rd=1, qd=DNSQR(qname=ev.qname_norm, qtype=ev.qtype))
        )
        qry.time = q_time
        packets.append(qry)

        if ev.status == "paired":
            r_time = q_time + ((ev.latency_ms or 10.0) / 1000.0)
            rcode_num = 3 if ev.rcode == "NXDOMAIN" else 0
            an_rr = None
            if ev.answers and ev.answers[0].get("rtype") == "A":
                an_rr = DNSRR(
                    rrname=ev.qname_norm,
                    type="A",
                    ttl=int(ev.answers[0].get("ttl", 60)),
                    rdata=str(ev.answers[0].get("value", "93.184.216.34")),
                )
            resp = (
                IP(src=server_ip, dst=ev.client_ip)
                / UDP(sport=dport, dport=sport)
                / DNS(
                    id=txid,
                    qr=1,
                    rd=1,
                    ra=1,
                    rcode=rcode_num,
                    qd=DNSQR(qname=ev.qname_norm, qtype=ev.qtype),
                    an=an_rr,
                )
            )
            resp.time = r_time
            packets.append(resp)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), packets)
    return len(packets)
