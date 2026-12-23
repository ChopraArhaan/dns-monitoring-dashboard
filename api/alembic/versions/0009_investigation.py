"""Add Phase 8 investigation tables: passive_dns, incidents, analyst_notes.

Revision ID: 0009_investigation
Revises: 0008_threat_intel
Create Date: 2026-12-23 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0009_investigation"
down_revision: str | None = "0008_threat_intel"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "passive_dns",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("rrname", sa.String(length=255), nullable=False),
        sa.Column("rrtype", sa.String(length=16), nullable=False),
        sa.Column("rdata", sa.String(length=255), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sensor_id", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_passive_dns")),
        sa.UniqueConstraint("rrname", "rrtype", "rdata", name="uq_passive_dns_triple"),
    )
    op.create_index(op.f("ix_passive_dns_rrname"), "passive_dns", ["rrname"])
    op.create_index("ix_passive_dns_rdata", "passive_dns", ["rdata"])
    op.create_index("ix_passive_dns_last_seen", "passive_dns", ["last_seen"])

    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("primary_client", sa.String(length=128), nullable=True),
        sa.Column("entities", sa.JSON(), nullable=False),
        sa.Column("finding_ids", sa.JSON(), nullable=False),
        sa.Column("mitre_techniques", sa.JSON(), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("timeline", sa.JSON(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incidents")),
    )
    op.create_index(op.f("ix_incidents_status"), "incidents", ["status"])
    op.create_index("ix_incidents_status_severity", "incidents", ["status", "severity"])
    op.create_index("ix_incidents_primary_client", "incidents", ["primary_client"])

    op.create_table(
        "analyst_notes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("author", sa.String(length=120), nullable=False),
        sa.Column("body_raw", sa.Text(), nullable=False),
        sa.Column("body_sanitized", sa.Text(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analyst_notes")),
    )
    op.create_index("ix_analyst_notes_target", "analyst_notes", ["target_type", "target_id"])


def downgrade() -> None:
    op.drop_index("ix_analyst_notes_target", table_name="analyst_notes")
    op.drop_table("analyst_notes")
    op.drop_index("ix_incidents_primary_client", table_name="incidents")
    op.drop_index("ix_incidents_status_severity", table_name="incidents")
    op.drop_index(op.f("ix_incidents_status"), table_name="incidents")
    op.drop_table("incidents")
    op.drop_index("ix_passive_dns_last_seen", table_name="passive_dns")
    op.drop_index("ix_passive_dns_rdata", table_name="passive_dns")
    op.drop_index(op.f("ix_passive_dns_rrname"), table_name="passive_dns")
    op.drop_table("passive_dns")
