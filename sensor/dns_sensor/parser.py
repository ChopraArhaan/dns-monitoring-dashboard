"""Hardened, bounds-checked DNS wire-format and Scapy packet parser."""

from __future__ import annotations

import ipaddress
import struct
from datetime import UTC, datetime
from typing import Any, Literal

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from dns_sensor.models import DnsAnswer, ParsedDnsMessage

MAX_PACKET_SIZE = 65535
MAX_NAME_BYTES = 255
MAX_LABEL_LEN = 63
MAX_LABELS = 127
MAX_POINTER_HOPS = 16
MAX_RR_COUNT = 128

QTYPE_MAP: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    255: "ANY",
}

RCODE_MAP: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


class DnsParseError(ValueError):
    """Raised when a DNS packet violates structural bounds or is truncated."""


def normalize_domain(raw_name: str) -> str:
    """Normalize a domain name: strip trailing dot, lowercase, decode IDNA safely."""
    stripped = raw_name.strip().rstrip(".")
    if not stripped:
        return ""
    lowered = stripped.lower()
    if "xn--" in lowered:
        try:
            return lowered.encode("ascii").decode("idna").lower()
        except UnicodeError:
            return lowered
    return lowered


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name with strict bounds and pointer-loop protection."""
    length = len(data)
    if offset < 0 or offset >= length:
        raise DnsParseError("Name offset out of bounds")

    labels: list[str] = []
    pos = offset
    next_offset = offset
    jumped = False
    hops = 0
    total_wire_bytes = 0

    while True:
        if pos >= length:
            raise DnsParseError("Truncated domain name")

        label_len = data[pos]
        if label_len == 0:
            if not jumped:
                next_offset = pos + 1
            break

        # Compression pointer (11xxxxxx xxxxxxxx)
        if (label_len & 0xC0) == 0xC0:
            if pos + 1 >= length:
                raise DnsParseError("Truncated compression pointer")
            ptr = ((label_len & 0x3F) << 8) | data[pos + 1]
            if ptr >= length or ptr == pos:
                raise DnsParseError("Invalid compression pointer target")
            if not jumped:
                next_offset = pos + 2
            jumped = True
            hops += 1
            if hops > MAX_POINTER_HOPS:
                raise DnsParseError("Compression pointer loop detected")
            pos = ptr
            continue

        if (label_len & 0xC0) != 0:
            raise DnsParseError("Unsupported DNS label type")

        if label_len > MAX_LABEL_LEN:
            raise DnsParseError("DNS label exceeds 63 bytes")

        pos += 1
        if pos + label_len > length:
            raise DnsParseError("Truncated DNS label")

        total_wire_bytes += label_len + 1
        if total_wire_bytes > MAX_NAME_BYTES or len(labels) >= MAX_LABELS:
            raise DnsParseError("DNS domain name exceeds maximum length/labels")

        raw_label = data[pos : pos + label_len].decode("latin-1")
        labels.append(raw_label)
        pos += label_len

    return ".".join(labels), next_offset


def _format_rdata(rtype_num: int, rdata: bytes, full_packet: bytes, rdata_offset: int) -> str:
    """Safely format RDATA bytes for common DNS record types."""
    try:
        if rtype_num == 1 and len(rdata) == 4:
            return str(ipaddress.IPv4Address(rdata))
        if rtype_num == 28 and len(rdata) == 16:
            return str(ipaddress.IPv6Address(rdata))
        if rtype_num in {2, 5, 12}:
            name, _ = _read_name(full_packet, rdata_offset)
            return normalize_domain(name)
        if rtype_num == 15 and len(rdata) >= 3:
            pref = struct.unpack("!H", rdata[:2])[0]
            exchange, _ = _read_name(full_packet, rdata_offset + 2)
            return f"{pref} {normalize_domain(exchange)}"
        if rtype_num == 16:
            pos = 0
            parts: list[str] = []
            while pos < len(rdata):
                seg_len = rdata[pos]
                pos += 1
                if pos + seg_len > len(rdata):
                    break
                parts.append(rdata[pos : pos + seg_len].decode("utf-8", errors="replace"))
                pos += seg_len
            return "".join(parts)
        if rtype_num == 33 and len(rdata) >= 7:
            prio, weight, port = struct.unpack("!HHH", rdata[:6])
            target, _ = _read_name(full_packet, rdata_offset + 6)
            return f"{prio} {weight} {port} {normalize_domain(target)}"
        if rtype_num == 6:
            mname, next_pos = _read_name(full_packet, rdata_offset)
            rname, _ = _read_name(full_packet, next_pos)
            return f"{normalize_domain(mname)} {normalize_domain(rname)}"
    except DnsParseError:
        return rdata.hex()
    return rdata.hex()


def parse_dns_payload(
    payload: bytes,
    *,
    src_ip: str = "0.0.0.0",  # noqa: S104
    dst_ip: str = "0.0.0.0",  # noqa: S104
    src_port: int = 0,
    dst_port: int = 53,
    protocol: Literal["UDP", "TCP"] = "UDP",
    timestamp: datetime | None = None,
) -> ParsedDnsMessage:
    """Parse raw DNS wire bytes into a ParsedDnsMessage with strict bounds checking."""
    if len(payload) < 12:
        raise DnsParseError("DNS header shorter than 12 bytes")
    if len(payload) > MAX_PACKET_SIZE:
        raise DnsParseError("DNS payload exceeds 65535 bytes")

    txid, raw_flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", payload[:12])

    if (
        qdcount > MAX_RR_COUNT
        or ancount > MAX_RR_COUNT
        or nscount > MAX_RR_COUNT
        or arcount > MAX_RR_COUNT
    ):
        raise DnsParseError("RR count exceeds safety cap")

    flags = {
        "qr": bool((raw_flags >> 15) & 1),
        "aa": bool((raw_flags >> 10) & 1),
        "tc": bool((raw_flags >> 9) & 1),
        "rd": bool((raw_flags >> 8) & 1),
        "ra": bool((raw_flags >> 7) & 1),
        "ad": bool((raw_flags >> 5) & 1),
        "cd": bool((raw_flags >> 4) & 1),
    }
    rcode_num = raw_flags & 0x0F
    rcode = RCODE_MAP.get(rcode_num, f"RCODE{rcode_num}")

    offset = 12
    qname_raw = ""
    qname_norm = ""
    qtype = "UNKNOWN"

    for q_idx in range(qdcount):
        name, offset = _read_name(payload, offset)
        if offset + 4 > len(payload):
            raise DnsParseError("Truncated DNS question")
        qtype_num, _qclass = struct.unpack("!HH", payload[offset : offset + 4])
        offset += 4
        if q_idx == 0:
            qname_raw = name
            qname_norm = normalize_domain(name)
            qtype = QTYPE_MAP.get(qtype_num, f"TYPE{qtype_num}")

    answers: list[DnsAnswer] = []
    ttls: list[int] = []
    edns0: dict[str, Any] | None = None

    total_rrs = ancount + nscount + arcount
    for rr_idx in range(total_rrs):
        if offset >= len(payload):
            raise DnsParseError("Truncated DNS resource record")
        _rr_name, offset = _read_name(payload, offset)
        if offset + 10 > len(payload):
            raise DnsParseError("Truncated DNS resource record header")
        rtype_num, rclass, ttl, rdlength = struct.unpack("!HHIH", payload[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(payload):
            raise DnsParseError("Truncated DNS RDATA")
        rdata_offset = offset
        rdata = payload[offset : offset + rdlength]
        offset += rdlength

        if rtype_num == 41:
            ext_rcode = (ttl >> 24) & 0xFF
            do_bit = bool((ttl >> 15) & 1)
            edns0 = {
                "udp_payload_size": rclass,
                "ext_rcode": ext_rcode,
                "do_bit": do_bit,
            }
            continue

        if rr_idx < ancount:
            rtype_str = QTYPE_MAP.get(rtype_num, f"TYPE{rtype_num}")
            val = _format_rdata(rtype_num, rdata, payload, rdata_offset)
            answers.append(DnsAnswer(rtype=rtype_str, value=val, ttl=ttl))
            ttls.append(ttl)

    return ParsedDnsMessage(
        timestamp=timestamp or datetime.now(UTC),
        protocol=protocol,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        txid=txid,
        is_response=flags["qr"],
        qname_raw=qname_raw,
        qname_norm=qname_norm,
        qtype=qtype,
        rcode=rcode,
        flags=flags,
        edns0=edns0,
        answers=answers,
        ttl_min=min(ttls) if ttls else None,
        packet_size=len(payload),
    )


def parse_scapy_packet(packet: Packet) -> ParsedDnsMessage | None:
    """Extract IP/UDP/TCP DNS payload from a Scapy packet safely."""
    src_ip: str | None = None
    dst_ip: str | None = None
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif packet.haslayer(IPv6):
        ip6_layer = packet[IPv6]
        src_ip = str(ip6_layer.src)
        dst_ip = str(ip6_layer.dst)

    if src_ip is None or dst_ip is None:
        return None

    ts = (
        datetime.fromtimestamp(float(packet.time), tz=UTC)
        if hasattr(packet, "time")
        else datetime.now(UTC)
    )

    if packet.haslayer(UDP):
        udp = packet[UDP]
        if udp.sport != 53 and udp.dport != 53:
            return None
        raw_bytes = bytes(udp.payload)
        if not raw_bytes:
            return None
        return parse_dns_payload(
            raw_bytes,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
            protocol="UDP",
            timestamp=ts,
        )

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        if tcp.sport != 53 and tcp.dport != 53:
            return None
        raw_bytes = bytes(tcp.payload)
        if len(raw_bytes) < 2:
            return None
        msg_len = struct.unpack("!H", raw_bytes[:2])[0]
        if msg_len == 0 or 2 + msg_len > len(raw_bytes):
            raise DnsParseError("Truncated TCP DNS frame")
        return parse_dns_payload(
            raw_bytes[2 : 2 + msg_len],
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            protocol="TCP",
            timestamp=ts,
        )

    return None
