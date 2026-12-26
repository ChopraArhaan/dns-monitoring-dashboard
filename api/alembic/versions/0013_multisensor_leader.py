"""Add Phase 11 multi-sensor registry and replay nonce tables.

Revision ID: 0013_multisensor_leader
Revises: 0012_auth_rbac_audit
Create Date: 2026-12-26 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0013_multisensor_leader"
down_revision: str | None = "0012_auth_rbac_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "sensor_registrations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("sensor_id", sa.String(length=80), nullable=False),
        sa.Column("site_label", sa.String(length=64), nullable=False),
        sa.Column("api_key_hash", sa.String(length=64), nullable=False),
        sa.Column("key_last4", sa.String(length=16), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("last_ip", sa.String(length=64), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("spool_depth", sa.Integer(), nullable=False),
        sa.Column("drop_count", sa.Integer(), nullable=False),
        sa.Column("clock_skew_ms", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sensor_registrations")),
    )
    op.create_index(
        op.f("ix_sensor_registrations_sensor_id"),
        "sensor_registrations",
        ["sensor_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_sensor_registrations_site_label"), "sensor_registrations", ["site_label"]
    )
    op.create_index(
        op.f("ix_sensor_registrations_api_key_hash"),
        "sensor_registrations",
        ["api_key_hash"],
        unique=True,
    )
    op.create_index(op.f("ix_sensor_registrations_revoked"), "sensor_registrations", ["revoked"])

    op.create_table(
        "sensor_replay_nonces",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("sensor_id", sa.String(length=80), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sensor_replay_nonces")),
        sa.UniqueConstraint("sensor_id", "nonce", name="uq_sensor_nonce"),
    )
    op.create_index(
        op.f("ix_sensor_replay_nonces_sensor_id"), "sensor_replay_nonces", ["sensor_id"]
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_sensor_replay_nonces_sensor_id"), table_name="sensor_replay_nonces")
    op.drop_table("sensor_replay_nonces")
    op.drop_index(op.f("ix_sensor_registrations_revoked"), table_name="sensor_registrations")
    op.drop_index(op.f("ix_sensor_registrations_api_key_hash"), table_name="sensor_registrations")
    op.drop_index(op.f("ix_sensor_registrations_site_label"), table_name="sensor_registrations")
    op.drop_index(op.f("ix_sensor_registrations_sensor_id"), table_name="sensor_registrations")
    op.drop_table("sensor_registrations")
