"""Injection-safe blocklist hostname validation, NEVER-BLOCK guard & resolver exporters."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime

STRICT_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)

NEVER_BLOCK_DOMAINS = frozenset(
    {
        "localhost",
        "local",
        "arpa",
        "in-addr.arpa",
        "ip6.arpa",
        "google.com",
        "googleapis.com",
        "cloudflare.com",
        "cloudflare-dns.com",
        "microsoft.com",
        "apple.com",
        "amazonaws.com",
        "github.com",
        "pool.ntp.org",
    }
)


def validate_block_hostname(raw: str) -> str:
    """Strictly validate a hostname for resolver blocklist export (injection-safe)."""
    s = raw.strip().lower().rstrip(".")
    if any(ch in s for ch in (" ", "\t", "\n", "\r", ";", '"', "'", "$", "#", "\\", "/")):
        raise ValueError(f"Unsafe characters in hostname: {raw!r}")
    if not STRICT_HOSTNAME_RE.match(s):
        raise ValueError(f"Invalid hostname for blocklist export: {raw!r}")
    return s


def is_never_block(hostname: str, extra_allowlist: set[str] | None = None) -> tuple[bool, str]:
    """Check hard-coded NEVER-BLOCK safety list and optional Phase 4 allowlist."""
    norm = hostname.strip().lower().rstrip(".")
    if norm in NEVER_BLOCK_DOMAINS or any(norm.endswith(f".{nb}") for nb in NEVER_BLOCK_DOMAINS):
        return True, "Matches hard-coded NEVER-BLOCK infrastructure/top-site list"
    if norm.endswith((".local", ".internal", ".lan", ".corp", ".home.arpa")):
        return True, "Internal zone cannot be auto-blocked"
    if extra_allowlist and norm in {d.strip().lower().rstrip(".") for d in extra_allowlist}:
        return True, "Matches operator allowlist"
    return False, ""


def export_blocklist(domains: list[str], fmt: str) -> tuple[str, str, str]:
    """Render validated domains into resolver-specific syntax.

    Returns (content, media_type, etag).
    """
    safe: list[str] = []
    seen: set[str] = set()
    for raw in domains:
        try:
            host = validate_block_hostname(raw)
        except ValueError:
            continue
        if host not in seen:
            seen.add(host)
            safe.append(host)
    safe.sort()

    f = fmt.lower().strip()
    now_serial = datetime.now(UTC).strftime("%Y%m%d%H")
    if f == "hosts":
        lines = ["# dns-monitoring-dashboard hosts export"] + [f"0.0.0.0 {d}" for d in safe]
        content, media = "\n".join(lines) + "\n", "text/plain"
    elif f == "plain":
        content, media = "\n".join(safe) + ("\n" if safe else ""), "text/plain"
    elif f == "pihole":
        lines = ["# dns-monitoring-dashboard Pi-hole adlist"] + safe
        content, media = "\n".join(lines) + "\n", "text/plain"
    elif f == "unbound":
        lines = ["# dns-monitoring-dashboard Unbound local-zone config"] + [
            f'local-zone: "{d}." always_nxdomain' for d in safe
        ]
        content, media = "\n".join(lines) + "\n", "text/plain"
    elif f == "bind":
        lines = [
            "// dns-monitoring-dashboard BIND response-policy snippet",
            'response-policy { zone "rpz.dns-monitor.local"; };',
        ]
        content, media = "\n".join(lines) + "\n", "text/plain"
    elif f == "rpz":
        lines = [
            "$TTL 60",
            f"@ IN SOA localhost. root.localhost. {now_serial} 60 60 86400 60",
            "@ IN NS localhost.",
            *[f"{d} IN CNAME ." for d in safe],
        ]
        content, media = "\n".join(lines) + "\n", "text/plain"
    else:
        raise ValueError(f"Unsupported export format: {fmt!r}")

    etag = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
    return content, media, f'"{etag}"'
