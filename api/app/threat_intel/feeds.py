"""Abuse feed catalog, hosts/domain parser, and SSRF-safe refresh helper."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.lists import BlocklistEntry
from app.models.threat_intel import ThreatFeed
from app.threat_intel.ssrf import safe_fetch_bytes

DEFAULT_FEEDS: list[dict[str, str]] = [
    {
        "name": "urlhaus",
        "feed_type": "domains",
        "url": "https://urlhaus.abuse.ch/downloads/text_online/",
        "license_note": "CC0 / abuse.ch Terms (non-commercial & attribution recommended)",
        "attribution": "abuse.ch URLhaus",
    },
    {
        "name": "openphish_community",
        "feed_type": "domains",
        "url": "https://openphish.com/feed.txt",
        "license_note": "Community feed for research/non-commercial use",
        "attribution": "OpenPhish Community",
    },
]


def parse_feed_domains(raw_text: str) -> list[str]:
    """Extract normalized domains from plain domain-list, URL-list, or hosts-file text."""
    seen: set[str] = set()
    out: list[str] = []
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith(("http://", "https://")):
            host = (urlparse(s).hostname or "").strip().lower().rstrip(".")
        else:
            parts = s.split()
            cand = (
                parts[1]
                if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1")  # noqa: S104
                else parts[0]
            )
            host = cand.strip().lower().rstrip(".")
        if host and "." in host and len(host) <= 253 and host not in seen:
            seen.add(host)
            out.append(host)
    return out


async def seed_default_feeds(session: AsyncSession) -> None:
    """Ensure default feed definitions exist in threat_feeds (idempotent)."""
    for item in DEFAULT_FEEDS:
        existing = (
            await session.execute(select(ThreatFeed).where(ThreatFeed.name == item["name"]))
        ).scalar_one_or_none()
        if existing is None:
            session.add(ThreatFeed(**item, enabled=False))
    await session.commit()


async def import_feed_text(session: AsyncSession, feed: ThreatFeed, raw_text: str) -> int:
    """Import parsed domains into BlocklistEntry and update feed health metadata."""
    now = datetime.now(UTC)
    domains = parse_feed_domains(raw_text)
    existing = set(
        (
            await session.execute(
                select(BlocklistEntry.domain).where(BlocklistEntry.source == feed.name)
            )
        )
        .scalars()
        .all()
    )
    added = 0
    for dom in domains:
        if dom not in existing:
            session.add(BlocklistEntry(domain=dom, source=feed.name))
            existing.add(dom)
            added += 1
    feed.entry_count = len(existing)
    feed.last_refresh_at = now
    feed.last_success_at = now
    feed.last_error = None
    await session.commit()
    return added


async def refresh_feed(
    session: AsyncSession,
    feed: ThreatFeed,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """Fetch a feed URL safely (SSRF-guarded) and import domains into BlocklistEntry."""
    feed.last_refresh_at = datetime.now(UTC)
    try:
        raw = await safe_fetch_bytes(
            feed.url,
            timeout_s=10.0,
            max_bytes=5_000_000,
            transport=transport,
        )
        return await import_feed_text(session, feed, raw.decode("utf-8", errors="ignore"))
    except Exception as exc:
        feed.last_error = f"{type(exc).__name__}: {exc}"[:400]
        await session.commit()
        raise
