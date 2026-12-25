"""ORM models for Phase 10 AI-assisted analyst features."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AiConfig(Base):
    """Singleton configuration row for optional AI provider & privacy controls."""

    __tablename__ = "ai_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kill_switch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, default="none")
    endpoint: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    model: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    api_key_encrypted: Mapped[str] = mapped_column(Text, nullable=False, default="")
    api_key_last4: Mapped[str] = mapped_column(String(16), nullable=False, default="")

    # Privacy / data minimization
    pseudonymize_ips: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    hash_internal_domains: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    max_evidence_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=8192)
    store_full_prompts: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # Cost & rate controls
    max_tokens_per_request: Mapped[int] = mapped_column(Integer, nullable=False, default=1024)
    daily_budget_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=100_000)
    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, nullable=False, default=30)

    # Digest scheduling
    digest_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    digest_period: Mapped[str] = mapped_column(String(16), nullable=False, default="daily")
    digest_channel_id: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class AiAuditLog(Base):
    """Audit log of every AI model invocation (no secrets stored)."""

    __tablename__ = "ai_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    purpose: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    user_label: Mapped[str] = mapped_column(String(120), nullable=False, default="analyst")
    request_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    prompt_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    cache_hit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    grounded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    fallback_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    fallback_reason: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    stored_prompt: Mapped[str | None] = mapped_column(Text, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )


class AiSummaryCache(Base):
    """Evidence-hash-keyed cache for alert/incident explanations."""

    __tablename__ = "ai_summary_cache"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    entity_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    entity_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    grounded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, default="none")
    model: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    fallback_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class AiDigest(Base):
    """Stored daily/weekly digest with deterministic metrics and optional AI narrative."""

    __tablename__ = "ai_digests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    period: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    data_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    narrative_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    markdown: Mapped[str] = mapped_column(Text, nullable=False, default="")
    grounded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    fallback_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    delivered_channel_id: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    delivery_id: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
