"""Add saved_views table and latency_ms index on dns_events.

Revision ID: 0003_saved_views_and_indexes
Revises: 0002_partitioned_dns_events
Create Date: 2026-12-17 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0003_saved_views_and_indexes"
down_revision: str | None = "0002_partitioned_dns_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "saved_views",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=True),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_saved_views")),
    )
    op.create_index(op.f("ix_saved_views_name"), "saved_views", ["name"], unique=True)
    op.create_index(
        "ix_dns_events_latency_ts",
        "dns_events",
        ["latency_ms", "timestamp"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_dns_events_latency_ts", table_name="dns_events")
    op.drop_index(op.f("ix_saved_views_name"), table_name="saved_views")
    op.drop_table("saved_views")
