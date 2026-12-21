"""Add Phase 7 threat intelligence, cache, feed, watchlist, hunt, and reputation tables.

Revision ID: 0008_threat_intel
Revises: 0007_devices_profiles
Create Date: 2026-12-21 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0008_threat_intel"
down_revision: str | None = "0007_devices_profiles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "enrichment_cache",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("provider", sa.String(length=48), nullable=False),
        sa.Column("subject_type", sa.String(length=16), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("is_hit", sa.Boolean(), nullable=False),
        sa.Column("is_negative", sa.Boolean(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_enrichment_cache")),
        sa.UniqueConstraint("provider", "subject_type", "subject", name="uq_enrich_prov_subj"),
    )
    op.create_index(op.f("ix_enrichment_cache_provider"), "enrichment_cache", ["provider"])
    op.create_index(op.f("ix_enrichment_cache_subject"), "enrichment_cache", ["subject"])
    op.create_index("ix_enrichment_cache_expires", "enrichment_cache", ["expires_at"])

    op.create_table(
        "threat_feeds",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("feed_type", sa.String(length=32), nullable=False),
        sa.Column("url", sa.String(length=512), nullable=False),
        sa.Column("license_note", sa.String(length=255), nullable=False),
        sa.Column("attribution", sa.String(length=255), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("entry_count", sa.Integer(), nullable=False),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_refresh_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_threat_feeds")),
    )
    op.create_index(op.f("ix_threat_feeds_name"), "threat_feeds", ["name"], unique=True)

    op.create_table(
        "watchlist_iocs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ioc_type", sa.String(length=24), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_watchlist_iocs")),
    )
    op.create_index(op.f("ix_watchlist_iocs_ioc_type"), "watchlist_iocs", ["ioc_type"])
    op.create_index(op.f("ix_watchlist_iocs_value"), "watchlist_iocs", ["value"])
    op.create_index("ix_watchlist_type_value", "watchlist_iocs", ["ioc_type", "value"])

    op.create_table(
        "hunt_jobs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ioc_id", sa.Integer(), nullable=True),
        sa.Column("ioc_type", sa.String(length=24), nullable=False),
        sa.Column("ioc_value", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("lookback_days", sa.Integer(), nullable=False),
        sa.Column("scanned_events", sa.Integer(), nullable=False),
        sa.Column("hit_count", sa.Integer(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("matched_clients", sa.JSON(), nullable=False),
        sa.Column("evidence_event_ids", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_hunt_jobs")),
    )
    op.create_index(op.f("ix_hunt_jobs_ioc_id"), "hunt_jobs", ["ioc_id"])
    op.create_index(op.f("ix_hunt_jobs_status"), "hunt_jobs", ["status"])

    op.create_table(
        "reputation_records",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("freshness", sa.String(length=24), nullable=False),
        sa.Column("breakdown", sa.JSON(), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reputation_records")),
    )
    op.create_index(
        op.f("ix_reputation_records_domain"), "reputation_records", ["domain"], unique=True
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_reputation_records_domain"), table_name="reputation_records")
    op.drop_table("reputation_records")
    op.drop_index(op.f("ix_hunt_jobs_status"), table_name="hunt_jobs")
    op.drop_index(op.f("ix_hunt_jobs_ioc_id"), table_name="hunt_jobs")
    op.drop_table("hunt_jobs")
    op.drop_index("ix_watchlist_type_value", table_name="watchlist_iocs")
    op.drop_index(op.f("ix_watchlist_iocs_value"), table_name="watchlist_iocs")
    op.drop_index(op.f("ix_watchlist_iocs_ioc_type"), table_name="watchlist_iocs")
    op.drop_table("watchlist_iocs")
    op.drop_index(op.f("ix_threat_feeds_name"), table_name="threat_feeds")
    op.drop_table("threat_feeds")
    op.drop_index("ix_enrichment_cache_expires", table_name="enrichment_cache")
    op.drop_index(op.f("ix_enrichment_cache_subject"), table_name="enrichment_cache")
    op.drop_index(op.f("ix_enrichment_cache_provider"), table_name="enrichment_cache")
    op.drop_table("enrichment_cache")
