"""Append-only SHA-256 hash-chained security audit log with tamper verification."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import AuditLogEntry

GENESIS_HASH = "0" * 64
SENSITIVE_KEYS = frozenset(
    {"password", "token", "secret", "api_key", "authorization", "cookie", "totp_secret"}
)


def _redact_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if any(sk in k.lower() for sk in SENSITIVE_KEYS):
            clean[k] = "[REDACTED]"
        else:
            clean[k] = v
    return clean


def compute_entry_hash(
    *,
    seq: int,
    prev_hash: str,
    actor_username: str,
    action: str,
    resource: str,
    outcome: str,
    created_at_iso: str,
    details: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 digest linking this entry to prev_hash."""
    canonical = json.dumps(
        {
            "seq": seq,
            "prev_hash": prev_hash,
            "actor_username": actor_username,
            "action": action,
            "resource": resource,
            "outcome": outcome,
            "created_at": created_at_iso,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def append_audit_entry(
    session: AsyncSession,
    *,
    action: str,
    actor_username: str = "anonymous",
    actor_role: str = "anonymous",
    actor_id: int | None = None,
    resource: str = "",
    source_ip: str = "",
    outcome: str = "allow",
    details: dict[str, Any] | None = None,
) -> AuditLogEntry:
    """Append a tamper-evident hash-chained audit record."""
    last = (
        await session.execute(select(AuditLogEntry).order_by(AuditLogEntry.seq.desc()).limit(1))
    ).scalar_one_or_none()
    seq = 1 if last is None else last.seq + 1
    prev_hash = GENESIS_HASH if last is None else last.entry_hash
    now = datetime.now(UTC)
    safe_details = _redact_details(details)
    entry_hash = compute_entry_hash(
        seq=seq,
        prev_hash=prev_hash,
        actor_username=actor_username,
        action=action,
        resource=resource,
        outcome=outcome,
        created_at_iso=now.isoformat(),
        details=safe_details,
    )
    entry = AuditLogEntry(
        seq=seq,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        actor_id=actor_id,
        actor_username=actor_username[:80],
        actor_role=actor_role[:24],
        action=action[:80],
        resource=resource[:255],
        source_ip=source_ip[:64],
        outcome=outcome[:16],
        details=safe_details,
        created_at=now,
    )
    session.add(entry)
    await session.commit()
    await session.refresh(entry)
    return entry


async def verify_audit_chain(session: AsyncSession) -> dict[str, Any]:
    """Walk the entire audit log in seq order and detect any tampering or gaps."""
    rows = (
        (await session.execute(select(AuditLogEntry).order_by(AuditLogEntry.seq.asc())))
        .scalars()
        .all()
    )
    expected_prev = GENESIS_HASH
    expected_seq = 1
    for row in rows:
        if row.seq != expected_seq or row.prev_hash != expected_prev:
            return {"valid": False, "broken_at_seq": row.seq, "checked": expected_seq - 1}
        created_iso = (
            row.created_at.replace(tzinfo=UTC).isoformat()
            if row.created_at.tzinfo is None
            else row.created_at.isoformat()
        )
        recomputed = compute_entry_hash(
            seq=row.seq,
            prev_hash=row.prev_hash,
            actor_username=row.actor_username,
            action=row.action,
            resource=row.resource,
            outcome=row.outcome,
            created_at_iso=created_iso,
            details=row.details or {},
        )
        if recomputed != row.entry_hash:
            return {"valid": False, "broken_at_seq": row.seq, "checked": expected_seq - 1}
        expected_prev = row.entry_hash
        expected_seq += 1
    return {"valid": True, "broken_at_seq": None, "checked": len(rows)}
