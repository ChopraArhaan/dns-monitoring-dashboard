"""Add devices table for per-device behavioral baselining and profiles.

Revision ID: 0007_devices_and_behavioral_profiles
Revises: 0006_protected_brands
Create Date: 2026-12-20 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0007_devices_and_behavioral_profiles"
down_revision: str | None = "0006_protected_brands"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "devices",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("device_key", sa.String(length=128), nullable=False),
        sa.Column("identity_source", sa.String(length=32), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=True),
        sa.Column("peer_group", sa.String(length=64), nullable=False),
        sa.Column("is_pseudonymized", sa.Boolean(), nullable=False),
        sa.Column("is_forwarder", sa.Boolean(), nullable=False),
        sa.Column("profile_status", sa.String(length=32), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("nxdomain_count", sa.Integer(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("learning_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("active_hours", sa.JSON(), nullable=False),
        sa.Column("qtype_counts", sa.JSON(), nullable=False),
        sa.Column("tld_counts", sa.JSON(), nullable=False),
        sa.Column("domain_counts", sa.JSON(), nullable=False),
        sa.Column("seen_domain_bloom", sa.Text(), nullable=False),
        sa.Column("baseline_hourly_volume", sa.JSON(), nullable=False),
        sa.Column("expected_behaviors", sa.JSON(), nullable=False),
        sa.Column("reset_count", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_devices")),
    )
    op.create_index(op.f("ix_devices_device_key"), "devices", ["device_key"], unique=True)
    op.create_index(op.f("ix_devices_last_seen"), "devices", ["last_seen"], unique=False)
    op.create_index(op.f("ix_devices_peer_group"), "devices", ["peer_group"], unique=False)
    op.create_index(op.f("ix_devices_profile_status"), "devices", ["profile_status"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_devices_profile_status"), table_name="devices")
    op.drop_index(op.f("ix_devices_peer_group"), table_name="devices")
    op.drop_index(op.f("ix_devices_last_seen"), table_name="devices")
    op.drop_index(op.f("ix_devices_device_key"), table_name="devices")
    op.drop_table("devices")
