"""Add Phase 10 AI analyst tables: ai_config, ai_audit_logs, ai_summary_cache, ai_digests.

Revision ID: 0011_ai_analyst
Revises: 0010_response
Create Date: 2026-12-25 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0011_ai_analyst"
down_revision: str | None = "0010_response"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_config",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("kill_switch", sa.Boolean(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("endpoint", sa.String(length=512), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("api_key_encrypted", sa.Text(), nullable=False),
        sa.Column("api_key_last4", sa.String(length=16), nullable=False),
        sa.Column("pseudonymize_ips", sa.Boolean(), nullable=False),
        sa.Column("hash_internal_domains", sa.Boolean(), nullable=False),
        sa.Column("max_evidence_bytes", sa.Integer(), nullable=False),
        sa.Column("store_full_prompts", sa.Boolean(), nullable=False),
        sa.Column("max_tokens_per_request", sa.Integer(), nullable=False),
        sa.Column("daily_budget_tokens", sa.Integer(), nullable=False),
        sa.Column("rate_limit_per_minute", sa.Integer(), nullable=False),
        sa.Column("digest_enabled", sa.Boolean(), nullable=False),
        sa.Column("digest_period", sa.String(length=16), nullable=False),
        sa.Column("digest_channel_id", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_config")),
    )

    op.create_table(
        "ai_audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("purpose", sa.String(length=48), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("user_label", sa.String(length=120), nullable=False),
        sa.Column("request_bytes", sa.Integer(), nullable=False),
        sa.Column("response_bytes", sa.Integer(), nullable=False),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False),
        sa.Column("completion_tokens", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("cache_hit", sa.Boolean(), nullable=False),
        sa.Column("grounded", sa.Boolean(), nullable=False),
        sa.Column("fallback_used", sa.Boolean(), nullable=False),
        sa.Column("fallback_reason", sa.String(length=255), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("stored_prompt", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_audit_logs")),
    )
    op.create_index(op.f("ix_ai_audit_logs_purpose"), "ai_audit_logs", ["purpose"])
    op.create_index(op.f("ix_ai_audit_logs_content_hash"), "ai_audit_logs", ["content_hash"])
    op.create_index(op.f("ix_ai_audit_logs_created_at"), "ai_audit_logs", ["created_at"])

    op.create_table(
        "ai_summary_cache",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("evidence_hash", sa.String(length=64), nullable=False),
        sa.Column("entity_type", sa.String(length=24), nullable=False),
        sa.Column("entity_id", sa.Integer(), nullable=False),
        sa.Column("summary_json", sa.JSON(), nullable=False),
        sa.Column("grounded", sa.Boolean(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("fallback_used", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_summary_cache")),
    )
    op.create_index(
        op.f("ix_ai_summary_cache_evidence_hash"),
        "ai_summary_cache",
        ["evidence_hash"],
        unique=True,
    )
    op.create_index(op.f("ix_ai_summary_cache_entity_type"), "ai_summary_cache", ["entity_type"])
    op.create_index(op.f("ix_ai_summary_cache_entity_id"), "ai_summary_cache", ["entity_id"])

    op.create_table(
        "ai_digests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("period", sa.String(length=16), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("data_json", sa.JSON(), nullable=False),
        sa.Column("narrative_text", sa.Text(), nullable=False),
        sa.Column("markdown", sa.Text(), nullable=False),
        sa.Column("grounded", sa.Boolean(), nullable=False),
        sa.Column("fallback_used", sa.Boolean(), nullable=False),
        sa.Column("delivered_channel_id", sa.Integer(), nullable=True),
        sa.Column("delivery_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_digests")),
    )
    op.create_index(op.f("ix_ai_digests_period"), "ai_digests", ["period"])
    op.create_index(op.f("ix_ai_digests_created_at"), "ai_digests", ["created_at"])


def downgrade() -> None:
    op.drop_index(op.f("ix_ai_digests_created_at"), table_name="ai_digests")
    op.drop_index(op.f("ix_ai_digests_period"), table_name="ai_digests")
    op.drop_table("ai_digests")
    op.drop_index(op.f("ix_ai_summary_cache_entity_id"), table_name="ai_summary_cache")
    op.drop_index(op.f("ix_ai_summary_cache_entity_type"), table_name="ai_summary_cache")
    op.drop_index(op.f("ix_ai_summary_cache_evidence_hash"), table_name="ai_summary_cache")
    op.drop_table("ai_summary_cache")
    op.drop_index(op.f("ix_ai_audit_logs_created_at"), table_name="ai_audit_logs")
    op.drop_index(op.f("ix_ai_audit_logs_content_hash"), table_name="ai_audit_logs")
    op.drop_index(op.f("ix_ai_audit_logs_purpose"), table_name="ai_audit_logs")
    op.drop_table("ai_audit_logs")
    op.drop_table("ai_config")
