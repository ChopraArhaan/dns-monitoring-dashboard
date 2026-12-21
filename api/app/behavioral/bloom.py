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


def choose_bloom_params(expected_items: int, target_fpr: float = 0.01) -> tuple[int, int]:
    """Compute (m_bits, k_hashes) for a target false-positive rate and item count."""
    n = max(1, expected_items)
    p = min(0.5, max(1e-6, target_fpr))
    m = int(math.ceil(-(n * math.log(p)) / (math.log(2.0) ** 2)))
    # Round up to full byte boundary
    m = ((m + 7) // 8) * 8
    k = max(1, int(round((m / n) * math.log(2.0))))
    return m, k


def bloom_fpr_table(
    m_bits: int = 8192, k_hashes: int = 5, counts: list[int] | None = None
) -> list[dict[str, float | int]]:
    """Return theoretical FPR vs. stored-domain counts for documentation and sizing."""
    sample_counts = counts or [100, 250, 500, 800, 1000, 1500, 2000]
    bf = CompactBloomFilter(m_bits=m_bits, k_hashes=k_hashes)
    return [
        {
            "domains": n,
            "m_bits": m_bits,
            "k_hashes": k_hashes,
            "bytes": (m_bits + 7) // 8,
            "theoretical_fpr": bf.estimated_fpr(n),
        }
        for n in sample_counts
    ]


class RotatingBloomFilter:
    """Two-generation Bloom filter that rotates before saturation so FPR stays bounded."""

    def __init__(
        self,
        m_bits: int = 8192,
        k_hashes: int = 5,
        rotate_at_items: int = 800,
    ) -> None:
        self.m_bits = m_bits
        self.k_hashes = k_hashes
        self.rotate_at_items = max(10, rotate_at_items)
        self.current = CompactBloomFilter(m_bits=m_bits, k_hashes=k_hashes)
        self.previous = CompactBloomFilter(m_bits=m_bits, k_hashes=k_hashes)
        self.current_count = 0
        self.rotations = 0

    def add(self, item: str) -> bool:
        """Insert item; returns True if item appears newly seen across both generations."""
        is_new = not (self.current.contains(item) or self.previous.contains(item))
        if self.current_count >= self.rotate_at_items:
            self.previous = self.current
            self.current = CompactBloomFilter(m_bits=self.m_bits, k_hashes=self.k_hashes)
            self.current_count = 0
            self.rotations += 1
        self.current.add(item)
        if is_new:
            self.current_count += 1
        return is_new

    def contains(self, item: str) -> bool:
        """Return True if item is likely present in active or previous generation."""
        return self.current.contains(item) or self.previous.contains(item)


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
