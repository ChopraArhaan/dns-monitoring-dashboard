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


def _validated_target(
    url: str,
    *,
    resolver: Callable[[str], list[str]] | None = None,
    allow_http: bool = True,
) -> tuple[str, str, str]:
    """Validate URL and return (safe_url, host_header, resolved_public_ip)."""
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

    chosen_ip: str
    try:
        parsed_ip = ipaddress.ip_address(host)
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
        chosen_ip = str(ipaddress.ip_address(resolved_ips[0]))
    else:
        if not is_public_ip(host):
            raise SsrfBlockedError(f"Blocked non-public IP literal: {host}")
        chosen_ip = str(parsed_ip)

    port_suffix = f":{parsed.port}" if parsed.port else ""
    host_header = f"{host}{port_suffix}"
    ip_host = f"[{chosen_ip}]" if ":" in chosen_ip else chosen_ip
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    pinned_url = f"{parsed.scheme.lower()}://{ip_host}{port_suffix}{path}{query}"
    return pinned_url, host_header, chosen_ip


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
    """Fetch URL pinned to a validated public IP with redirect re-validation and caps."""
    current_url = url.strip()
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout_s),
        follow_redirects=False,
        transport=transport,
    ) as client:
        for _ in range(max_redirects + 1):
            pinned_url, host_header, _ = _validated_target(current_url, resolver=resolver)
            req_headers = {"Host": host_header, **(headers or {})}
            req_target = current_url if transport is not None else pinned_url
            if req_target.startswith(("http://", "https://")):
                resp = await client.get(req_target, headers=req_headers)
            else:
                raise SsrfBlockedError("Invalid request target scheme")
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    raise SsrfBlockedError("Redirect missing Location header")
                current_url = urljoin(current_url, loc)
                continue
            resp.raise_for_status()
            content = resp.content
            if len(content) > max_bytes:
                raise SsrfBlockedError(
                    f"Response exceeded maximum allowed size ({len(content)} > {max_bytes} bytes)"
                )
            return content
    raise SsrfBlockedError(f"Exceeded maximum redirects ({max_redirects})")
