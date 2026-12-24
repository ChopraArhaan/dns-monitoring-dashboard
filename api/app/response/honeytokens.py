"""Honeytoken / canary domain generator and passive query matcher."""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.response import Honeytoken

SAFE_PREFIX_RE = re.compile(r"[^a-z0-9-]+")


def generate_canary_hostname(label: str, zone: str) -> str:
    """Generate a plausible, unguessable canary hostname inside the configured internal zone."""
    slug = SAFE_PREFIX_RE.sub("-", label.strip().lower()).strip("-")[:24] or "canary"
    clean_zone = zone.strip().lower().strip(".")
    token = secrets.token_hex(4)
    return f"{slug}-{token}.{clean_zone}"


async def check_honeytoken_hit(
    session: AsyncSession, *, qname: str, client_ip: str, event_id: str = ""
) -> Alert | None:
    """Raise a high-confidence alert if qname matches an active honeytoken (non-ignored IP)."""
    norm = qname.strip().lower().rstrip(".")
    token = (
        await session.execute(
            select(Honeytoken).where(Honeytoken.hostname == norm, Honeytoken.status == "active")
        )
    ).scalar_one_or_none()
    if token is None:
        return None
    if client_ip in set(token.ignore_ips or []):
        return None

    token.hit_count += 1
    token.last_hit_at = datetime.now(UTC)
    alert = Alert(
        detector="honeytoken_canary",
        detector_id="honeytoken_canary",
        severity=92,
        confidence=0.98,
        status="new",
        title=f"Honeytoken canary queried: {token.hostname} by {client_ip}",
        client_ip=client_ip,
        domain=token.hostname,
        reasons=[
            f"Device {client_ip} queried canary '{token.hostname}' "
            f"(label={token.label}, planted={token.planted_location or 'unspecified'}). "
            "Indicates possible internal reconnaissance."
        ],
        features={
            "honeytoken_id": token.id,
            "label": token.label,
            "planted_location": token.planted_location,
            "owner": token.owner,
        },
        evidence_event_ids=[event_id] if event_id else [],
        dedup_key=f"honeytoken:{token.id}:{client_ip}",
        mitre_technique="T1046",
    )
    session.add(alert)
    await session.commit()
    await session.refresh(alert)
    return alert
