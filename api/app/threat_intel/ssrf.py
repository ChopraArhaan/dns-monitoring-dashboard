"""SSRF safety guard and public-IP checks for threat-intelligence outbound requests."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urljoin, urlparse

import httpx

ALLOWED_SCHEMES = frozenset({"http", "https"})
METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "metadata.internal"})


class SsrfBlockedError(ValueError):
    """Raised when an outbound URL violates SSRF safety policy."""


def is_public_ip(ip_str: str) -> bool:
    """Return True iff ip_str parses as a globally routable public IP address."""
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _default_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return list({str(info[4][0]) for info in infos if info[4]})


def validate_outbound_url(
    url: str,
    *,
    resolver: Callable[[str], list[str]] | None = None,
    allow_http: bool = True,
) -> str:
    """Validate URL scheme, hostname, and resolved IPs against SSRF rules.

    Blocks:
    - non-http(s) schemes
    - missing hostnames or embedded credentials
    - known cloud metadata hostnames
    - any hostname resolving to private, loopback, link-local, multicast, or reserved IPs
    """
    parsed = urlparse(url.strip())
    allowed = ALLOWED_SCHEMES if allow_http else frozenset({"https"})
    if parsed.scheme.lower() not in allowed:
        raise SsrfBlockedError(f"Disallowed URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise SsrfBlockedError("URL must include a hostname")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("Embedded credentials in URL are not allowed")

    host = parsed.hostname.strip().lower()
    if host in METADATA_HOSTS or host == "localhost" or host.endswith(".localhost"):
        raise SsrfBlockedError(f"Blocked internal/metadata host: {host}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host)
    except ValueError:
        resolve_fn = resolver or _default_resolver
        try:
            resolved_ips = resolve_fn(host)
        except OSError as exc:
            raise SsrfBlockedError(f"DNS resolution failed for {host}: {exc}") from exc
        if not resolved_ips:
            raise SsrfBlockedError(f"Host {host} did not resolve to any IP address") from None
        for ip in resolved_ips:
            if not is_public_ip(ip):
                raise SsrfBlockedError(
                    f"Host {host} resolved to blocked non-public IP: {ip}"
                ) from None
    else:
        if not is_public_ip(host):
            raise SsrfBlockedError(f"Blocked non-public IP literal: {host}")

    return url.strip()


async def safe_fetch_bytes(
    url: str,
    *,
    timeout_s: float = 5.0,
    max_bytes: int = 2_000_000,
    max_redirects: int = 3,
    headers: dict[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Callable[[str], list[str]] | None = None,
) -> bytes:
    """Fetch URL with SSRF re-validation on every redirect hop, timeout, and size cap."""
    current = validate_outbound_url(url, resolver=resolver)
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout_s),
        follow_redirects=False,
        transport=transport,
    ) as client:
        for _ in range(max_redirects + 1):
            resp = await client.get(current, headers=headers)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    raise SsrfBlockedError("Redirect missing Location header")
                next_url = urljoin(current, loc)
                current = validate_outbound_url(next_url, resolver=resolver)
                continue
            resp.raise_for_status()
            content = resp.content
            if len(content) > max_bytes:
                raise SsrfBlockedError(
                    f"Response exceeded maximum allowed size ({len(content)} > {max_bytes} bytes)"
                )
            return content
    raise SsrfBlockedError(f"Exceeded maximum redirects ({max_redirects})")
