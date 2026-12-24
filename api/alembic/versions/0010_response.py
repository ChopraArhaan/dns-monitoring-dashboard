"""Add Phase 9 response tables: channels, deliveries, block_actions, honeytokens.

Revision ID: 0010_response
Revises: 0009_investigation
Create Date: 2026-12-24 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0010_response"
down_revision: str | None = "0009_investigation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "notification_channels",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("channel_type", sa.String(length=24), nullable=False),
        sa.Column("secret_encrypted", sa.Text(), nullable=False),
        sa.Column("secret_last4", sa.String(length=16), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("quiet_start_hour", sa.Integer(), nullable=True),
        sa.Column("quiet_end_hour", sa.Integer(), nullable=True),
        sa.Column("quiet_timezone", sa.String(length=64), nullable=False),
        sa.Column("critical_override", sa.Boolean(), nullable=False),
        sa.Column("rate_per_minute", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_channels")),
    )
    op.create_index(
        op.f("ix_notification_channels_name"), "notification_channels", ["name"], unique=True
    )

    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("channel_id", sa.Integer(), nullable=False),
        sa.Column("dedupe_key", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_notification_deliveries")),
    )
    op.create_index(
        op.f("ix_notification_deliveries_channel_id"), "notification_deliveries", ["channel_id"]
    )
    op.create_index(
        op.f("ix_notification_deliveries_dedupe_key"),
        "notification_deliveries",
        ["dedupe_key"],
        unique=True,
    )
    op.create_index("ix_notif_deliv_status", "notification_deliveries", ["status"])

    op.create_table(
        "block_actions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_ref", sa.String(length=255), nullable=False),
        sa.Column("owner", sa.String(length=120), nullable=False),
        sa.Column("proposed_by", sa.String(length=120), nullable=False),
        sa.Column("approved_by", sa.String(length=120), nullable=True),
        sa.Column("collateral_clients", sa.Integer(), nullable=False),
        sa.Column("collateral_queries", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_block_actions")),
    )
    op.create_index(op.f("ix_block_actions_domain"), "block_actions", ["domain"])
    op.create_index(op.f("ix_block_actions_status"), "block_actions", ["status"])
    op.create_index("ix_block_actions_domain_status", "block_actions", ["domain", "status"])

    op.create_table(
        "honeytokens",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("zone", sa.String(length=128), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=False),
        sa.Column("planted_location", sa.String(length=255), nullable=False),
        sa.Column("owner", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("ignore_ips", sa.JSON(), nullable=False),
        sa.Column("hit_count", sa.Integer(), nullable=False),
        sa.Column("last_hit_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_honeytokens")),
    )
    op.create_index(op.f("ix_honeytokens_hostname"), "honeytokens", ["hostname"], unique=True)
    op.create_index(op.f("ix_honeytokens_status"), "honeytokens", ["status"])


def downgrade() -> None:
    op.drop_index(op.f("ix_honeytokens_status"), table_name="honeytokens")
    op.drop_index(op.f("ix_honeytokens_hostname"), table_name="honeytokens")
    op.drop_table("honeytokens")
    op.drop_index("ix_block_actions_domain_status", table_name="block_actions")
    op.drop_index(op.f("ix_block_actions_status"), table_name="block_actions")
    op.drop_index(op.f("ix_block_actions_domain"), table_name="block_actions")
    op.drop_table("block_actions")
    op.drop_index("ix_notif_deliv_status", table_name="notification_deliveries")
    op.drop_index(
        op.f("ix_notification_deliveries_dedupe_key"), table_name="notification_deliveries"
    )
    op.drop_index(
        op.f("ix_notification_deliveries_channel_id"), table_name="notification_deliveries"
    )
    op.drop_table("notification_deliveries")
    op.drop_index(op.f("ix_notification_channels_name"), table_name="notification_channels")
    op.drop_table("notification_channels")
