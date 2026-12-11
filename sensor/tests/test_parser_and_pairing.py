"""Tests for DNS wire parser, TCP reassembly, normalization, and pairing."""

import struct
from datetime import UTC, datetime, timedelta

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP

from dns_sensor.pairer import DnsPairer
from dns_sensor.parser import (
    DnsParseError,
    normalize_domain,
    parse_dns_payload,
    parse_scapy_packet,
)
from dns_sensor.tcp_reassembly import TcpDnsReassembler


def test_normalize_domain_idna_and_dots() -> None:
    """Domain normalization lowercases, strips trailing dots, and decodes punycode."""
    assert normalize_domain("Example.COM.") == "example.com"
    assert normalize_domain("xn--bcher-kva.example.") == "bücher.example"
    assert normalize_domain("") == ""


def test_parse_udp_query_and_response_pairing() -> None:
    """UDP query and response pair by 5-tuple + TXID + qname + qtype and compute latency."""
    t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
    t1 = t0 + timedelta(milliseconds=25)

    qry_pkt = (
        IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=51234, dport=53)
        / DNS(id=0x1A2B, qr=0, rd=1, qd=DNSQR(qname="Example.COM.", qtype="A"))
    )
    qry_pkt.time = t0.timestamp()

    resp_pkt = (
        IP(src="8.8.8.8", dst="192.168.1.10")
        / UDP(sport=53, dport=51234)
        / DNS(
            id=0x1A2B,
            qr=1,
            rd=1,
            ra=1,
            tc=1,
            qd=DNSQR(qname="Example.COM.", qtype="A"),
            an=DNSRR(rrname="Example.COM.", type="A", ttl=120, rdata="93.184.216.34"),
        )
    )
    resp_pkt.time = t1.timestamp()

    q_msg = parse_scapy_packet(qry_pkt)
    r_msg = parse_scapy_packet(resp_pkt)
    assert q_msg is not None and r_msg is not None
    assert q_msg.qname_raw == "Example.COM"
    assert q_msg.qname_norm == "example.com"
    assert r_msg.flags["tc"] is True
    assert r_msg.answers[0].value == "93.184.216.34"

    pairer = DnsPairer(ttl_seconds=5.0, sensor_id="test")
    assert pairer.process(q_msg) == []
    events = pairer.process(r_msg)
    assert len(events) == 1
    ev = events[0]
    assert ev.status == "paired"
    assert ev.latency_ms == pytest.approx(25.0, abs=0.5)
    assert ev.ttl_min == 120


def test_unanswered_and_unsolicited_events() -> None:
    """Pairer emits unanswered on TTL expiry and unsolicited_response when no query exists."""
    t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
    pairer = DnsPairer(ttl_seconds=2.0)

    qry = parse_dns_payload(
        bytes(DNS(id=111, qr=0, qd=DNSQR(qname="lost.example.com", qtype="A"))),
        src_ip="10.0.0.2",
        dst_ip="8.8.8.8",
        src_port=40001,
        dst_port=53,
        timestamp=t0,
    )
    assert pairer.process(qry) == []

    # Unsolicited response arrives 5s later (also expires qry)
    unsol = parse_dns_payload(
        bytes(DNS(id=999, qr=1, qd=DNSQR(qname="spoof.example.com", qtype="A"))),
        src_ip="8.8.8.8",
        dst_ip="10.0.0.2",
        src_port=53,
        dst_port=40002,
        timestamp=t0 + timedelta(seconds=5),
    )
    events = pairer.process(unsol)
    statuses = [e.status for e in events]
    assert statuses == ["unanswered", "unsolicited_response"]


def test_tcp_stream_reassembly_split_segments() -> None:
    """TCP DNS reassembler handles length-prefixed frames split across segments."""
    dns_bytes = bytes(
        DNS(
            id=0x4455,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname="tcp.example.org", qtype="TXT"),
            an=DNSRR(rrname="tcp.example.org", type="TXT", ttl=60, rdata="hello"),
        )
    )
    frame = struct.pack("!H", len(dns_bytes)) + dns_bytes
    part1, part2 = frame[:10], frame[10:]

    reasm = TcpDnsReassembler()
    assert (
        reasm.feed(src_ip="8.8.8.8", src_port=53, dst_ip="10.0.0.5", dst_port=55555, data=part1)
        == []
    )
    msgs = reasm.feed(src_ip="8.8.8.8", src_port=53, dst_ip="10.0.0.5", dst_port=55555, data=part2)
    assert len(msgs) == 1
    assert msgs[0].protocol == "TCP"
    assert msgs[0].qtype == "TXT"
    assert msgs[0].answers[0].value == "hello"


def test_edns0_and_unknown_qtype() -> None:
    """Parser extracts EDNS0 OPT fields and unknown numeric qtypes."""
    # Query with qtype=65 (HTTPS) + OPT record (type 41)
    qname = b"\x07example\x03com\x00"
    header = struct.pack("!HHHHHH", 0x7777, 0x0100, 1, 0, 0, 1)
    question = qname + struct.pack("!HH", 65, 1)
    opt_rr = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
    msg = parse_dns_payload(header + question + opt_rr)

    assert msg.qtype == "TYPE65"
    assert msg.edns0 == {"udp_payload_size": 1232, "ext_rcode": 0, "do_bit": True}


def test_parse_scapy_tcp_single_packet() -> None:
    """Single-packet TCP DNS frame parses cleanly."""
    dns_bytes = bytes(DNS(id=77, qr=0, qd=DNSQR(qname="single-tcp.example.com", qtype="AAAA")))
    tcp_payload = struct.pack("!H", len(dns_bytes)) + dns_bytes
    pkt = IP(src="10.0.0.1", dst="1.1.1.1") / TCP(sport=44444, dport=53) / tcp_payload
    msg = parse_scapy_packet(pkt)
    assert msg is not None
    assert msg.protocol == "TCP"
    assert msg.qtype == "AAAA"

    with pytest.raises(DnsParseError):
        parse_scapy_packet(
            IP(src="10.0.0.1", dst="1.1.1.1") / TCP(sport=44444, dport=53) / b"\x00\x50abc"
        )
