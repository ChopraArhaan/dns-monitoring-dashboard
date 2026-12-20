"""Compact Bloom filter sketch and pluggable/pseudonymized device identity resolver."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math


class CompactBloomFilter:
    """Fixed-size Bloom filter for bounded-memory per-device seen-domain tracking.

    Default parameters: m=4096 bits (512 bytes), k=4 hashes.
    Theoretical false-positive rate: ~1.5% at n=500 distinct domains.
    """

    def __init__(self, m_bits: int = 4096, k_hashes: int = 4, raw_bytes: bytes | None = None):
        self.m_bits = m_bits
        self.k_hashes = k_hashes
        num_bytes = (m_bits + 7) // 8
        self._bits = (
            bytearray(raw_bytes)
            if raw_bytes and len(raw_bytes) == num_bytes
            else bytearray(num_bytes)
        )

    def _indices(self, item: str) -> list[int]:
        digest = hashlib.sha256(item.strip().lower().encode("utf-8")).digest()
        h1 = int.from_bytes(digest[:8], "big")
        h2 = int.from_bytes(digest[8:16], "big") or 1
        return [(h1 + i * h2) % self.m_bits for i in range(self.k_hashes)]

    def add(self, item: str) -> None:
        """Insert a domain into the Bloom filter."""
        for idx in self._indices(item):
            self._bits[idx // 8] |= 1 << (idx % 8)

    def __contains__(self, item: str) -> bool:
        return all((self._bits[idx // 8] >> (idx % 8)) & 1 for idx in self._indices(item))

    def contains(self, item: str) -> bool:
        """Return True if item is likely present in the Bloom filter."""
        return all((self._bits[idx // 8] >> (idx % 8)) & 1 for idx in self._indices(item))

    def to_b64(self) -> str:
        """Serialize filter bits as base64 string for compact DB storage."""
        return base64.b64encode(bytes(self._bits)).decode("ascii")

    @classmethod
    def from_b64(cls, data: str, m_bits: int = 4096, k_hashes: int = 4) -> CompactBloomFilter:
        """Restore filter from base64 string."""
        if not data:
            return cls(m_bits=m_bits, k_hashes=k_hashes)
        try:
            raw = base64.b64decode(data.encode("ascii"))
            return cls(m_bits=m_bits, k_hashes=k_hashes, raw_bytes=raw)
        except Exception:
            return cls(m_bits=m_bits, k_hashes=k_hashes)

    def estimated_fpr(self, n_items: int) -> float:
        """Return theoretical false-positive probability for n_items."""
        if n_items <= 0:
            return 0.0
        return round((1.0 - math.exp(-self.k_hashes * n_items / self.m_bits)) ** self.k_hashes, 5)


def resolve_device_identity(
    *,
    client_ip: str,
    mac: str | None = None,
    hostname: str | None = None,
    pseudonymize_secret: str | None = None,
) -> tuple[str, str, bool]:
    """Resolve pluggable device key -> (device_key, identity_source, is_pseudonymized)."""
    if mac:
        raw_key = mac.strip().lower()
        source = "mac"
    elif hostname:
        raw_key = hostname.strip().lower()
        source = "hostname"
    else:
        raw_key = client_ip.strip().lower()
        source = "ip"

    if pseudonymize_secret:
        digest = hmac.new(
            pseudonymize_secret.encode("utf-8"),
            raw_key.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        return f"dev-{digest}", source, True

    return raw_key, source, False
