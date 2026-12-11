"""TTL-bounded query/response pairing table for latency & anomaly signals."""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime

from dns_sensor.models import DnsEventPayload, ParsedDnsMessage

PairingKey = tuple[str, str, int, str, str, int, int]


class DnsPairer:
    """Pairs DNS queries with responses and emits unanswered / unsolicited events."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 5.0,
        max_pending: int = 50_000,
        sensor_id: str = "local",
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_pending = max_pending
        self._sensor_id = sensor_id
        self._pending: OrderedDict[PairingKey, ParsedDnsMessage] = OrderedDict()
        self._seq = 0

    @property
    def pending_count(self) -> int:
        """Number of queries currently awaiting a response."""
        return len(self._pending)

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def process(self, msg: ParsedDnsMessage) -> list[DnsEventPayload]:
        """Process one parsed DNS message and return zero or more emitted events."""
        emitted = self.expire_stale(msg.timestamp)

        if not msg.is_response:
            key: PairingKey = (
                msg.src_ip,
                msg.dst_ip,
                msg.txid,
                msg.qname_norm,
                msg.qtype,
                msg.src_port,
                msg.dst_port,
            )
            if len(self._pending) >= self._max_pending:
                _, evicted = self._pending.popitem(last=False)
                emitted.append(self._to_unanswered(evicted))
            self._pending[key] = msg
            self._pending.move_to_end(key)
            return emitted

        # Response: reverse client/server and ports
        resp_key: PairingKey = (
            msg.dst_ip,
            msg.src_ip,
            msg.txid,
            msg.qname_norm,
            msg.qtype,
            msg.dst_port,
            msg.src_port,
        )
        query = self._pending.pop(resp_key, None)
        if query is None:
            emitted.append(self._to_unsolicited(msg))
            return emitted

        latency_ms = max(0.0, (msg.timestamp - query.timestamp).total_seconds() * 1000.0)
        emitted.append(
            DnsEventPayload(
                event_id=DnsEventPayload.build_event_id(
                    query.timestamp,
                    query.src_ip,
                    msg.qname_norm or query.qname_norm,
                    msg.qtype,
                    msg.txid,
                    "paired",
                    self._next_seq(),
                ),
                timestamp=query.timestamp,
                client_ip=query.src_ip,
                client_port=query.src_port,
                server_ip=query.dst_ip,
                server_port=query.dst_port,
                qname=msg.qname_norm or query.qname_norm,
                qname_raw=msg.qname_raw or query.qname_raw,
                qname_norm=msg.qname_norm or query.qname_norm,
                qtype=msg.qtype,
                rcode=msg.rcode,
                txid=msg.txid,
                protocol=msg.protocol,
                latency_ms=round(latency_ms, 3),
                answers=[a.model_dump() for a in msg.answers],
                flags=msg.flags,
                edns0=msg.edns0 or query.edns0,
                packet_size=msg.packet_size,
                ttl_min=msg.ttl_min,
                status="paired",
                sensor_id=self._sensor_id,
            )
        )
        return emitted

    def expire_stale(self, now: datetime) -> list[DnsEventPayload]:
        """Expire pending queries older than ttl_seconds as unanswered."""
        expired: list[DnsEventPayload] = []
        while self._pending:
            first_key = next(iter(self._pending))
            query = self._pending[first_key]
            age = (now - query.timestamp).total_seconds()
            if age <= self._ttl_seconds:
                break
            self._pending.popitem(last=False)
            expired.append(self._to_unanswered(query))
        return expired

    def flush_all(self) -> list[DnsEventPayload]:
        """Flush all remaining pending queries as unanswered (e.g., at end of PCAP)."""
        flushed = [self._to_unanswered(q) for q in self._pending.values()]
        self._pending.clear()
        return flushed

    def _to_unanswered(self, query: ParsedDnsMessage) -> DnsEventPayload:
        return DnsEventPayload(
            event_id=DnsEventPayload.build_event_id(
                query.timestamp,
                query.src_ip,
                query.qname_norm,
                query.qtype,
                query.txid,
                "unanswered",
                self._next_seq(),
            ),
            timestamp=query.timestamp,
            client_ip=query.src_ip,
            client_port=query.src_port,
            server_ip=query.dst_ip,
            server_port=query.dst_port,
            qname=query.qname_norm,
            qname_raw=query.qname_raw,
            qname_norm=query.qname_norm,
            qtype=query.qtype,
            rcode="NO_RESPONSE",
            txid=query.txid,
            protocol=query.protocol,
            latency_ms=None,
            answers=[],
            flags=query.flags,
            edns0=query.edns0,
            packet_size=query.packet_size,
            ttl_min=None,
            status="unanswered",
            sensor_id=self._sensor_id,
        )

    def _to_unsolicited(self, resp: ParsedDnsMessage) -> DnsEventPayload:
        return DnsEventPayload(
            event_id=DnsEventPayload.build_event_id(
                resp.timestamp,
                resp.dst_ip,
                resp.qname_norm,
                resp.qtype,
                resp.txid,
                "unsolicited_response",
                self._next_seq(),
            ),
            timestamp=resp.timestamp,
            client_ip=resp.dst_ip,
            client_port=resp.dst_port,
            server_ip=resp.src_ip,
            server_port=resp.src_port,
            qname=resp.qname_norm,
            qname_raw=resp.qname_raw,
            qname_norm=resp.qname_norm,
            qtype=resp.qtype,
            rcode=resp.rcode,
            txid=resp.txid,
            protocol=resp.protocol,
            latency_ms=None,
            answers=[a.model_dump() for a in resp.answers],
            flags=resp.flags,
            edns0=resp.edns0,
            packet_size=resp.packet_size,
            ttl_min=resp.ttl_min,
            status="unsolicited_response",
            sensor_id=self._sensor_id,
        )
