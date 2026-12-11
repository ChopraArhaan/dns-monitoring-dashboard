"""Fuzz and malformed-corpus tests ensuring the DNS parser never crashes."""

import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from dns_sensor.parser import DnsParseError, parse_dns_payload


@given(st.binary(min_size=0, max_size=1024))
@settings(max_examples=200)
def test_fuzz_arbitrary_bytes_never_crash(payload: bytes) -> None:
    """Arbitrary byte sequences either parse cleanly or raise DnsParseError."""
    try:
        parse_dns_payload(payload)
    except DnsParseError:
        pass


@pytest.mark.parametrize(
    "malformed_payload",
    [
        b"",
        b"\x00" * 11,  # Header too short
        # Compression pointer self-loop at offset 12 (0xC00C)
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01",
        # Mutual 2-byte pointer loop: offset 12 -> 14, offset 14 -> 12
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0e\xc0\x0c\x00\x01\x00\x01",
        # Pointer out of bounds
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\xff\x00\x01\x00\x01",
        # Bogus RR count (ancount=500 > MAX_RR_COUNT)
        struct.pack("!HHHHHH", 1, 0x8000, 0, 500, 0, 0),
        # Label length exceeds remaining packet
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x20abc",
        # Unsupported label type (0x40)
        struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\x41a\x00\x00\x01\x00\x01",
    ],
)
def test_malformed_corpus_rejected_cleanly(malformed_payload: bytes) -> None:
    """All crafted malformed packets raise DnsParseError instead of crashing."""
    with pytest.raises(DnsParseError):
        parse_dns_payload(malformed_payload)
