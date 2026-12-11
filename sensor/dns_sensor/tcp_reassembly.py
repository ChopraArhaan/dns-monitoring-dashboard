"""TCP port 53 stream reassembly for length-prefixed DNS frames."""

from __future__ import annotations

import struct
from collections import OrderedDict
from datetime import UTC, datetime

from dns_sensor.models import ParsedDnsMessage
from dns_sensor.parser import DnsParseError, parse_dns_payload

MAX_FLOWS = 4096
MAX_BUFFER_BYTES = 131072


class TcpDnsReassembler:
    """Reassembles length-prefixed DNS messages across TCP segments per 4-tuple."""

    def __init__(
        self, max_flows: int = MAX_FLOWS, max_buffer_bytes: int = MAX_BUFFER_BYTES
    ) -> None:
        self._max_flows = max_flows
        self._max_buffer_bytes = max_buffer_bytes
        self._buffers: OrderedDict[tuple[str, int, str, int], bytearray] = OrderedDict()

    def feed(
        self,
        *,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        data: bytes,
        timestamp: datetime | None = None,
    ) -> list[ParsedDnsMessage]:
        """Append TCP payload bytes and return any complete parsed DNS messages."""
        if not data:
            return []

        key = (src_ip, src_port, dst_ip, dst_port)
        buf = self._buffers.get(key)
        if buf is None:
            if len(self._buffers) >= self._max_flows:
                self._buffers.popitem(last=False)
            buf = bytearray()
            self._buffers[key] = buf
        else:
            self._buffers.move_to_end(key)

        if len(buf) + len(data) > self._max_buffer_bytes:
            self._buffers.pop(key, None)
            raise DnsParseError("TCP DNS stream buffer exceeded maximum size")

        buf.extend(data)
        messages: list[ParsedDnsMessage] = []
        ts = timestamp or datetime.now(UTC)

        while len(buf) >= 2:
            msg_len = struct.unpack("!H", buf[:2])[0]
            if msg_len == 0:
                del buf[:2]
                raise DnsParseError("Zero-length TCP DNS frame")
            if len(buf) < 2 + msg_len:
                break
            frame = bytes(buf[2 : 2 + msg_len])
            del buf[: 2 + msg_len]
            messages.append(
                parse_dns_payload(
                    frame,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol="TCP",
                    timestamp=ts,
                )
            )

        if not buf:
            self._buffers.pop(key, None)

        return messages
