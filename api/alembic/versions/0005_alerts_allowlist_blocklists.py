"""Extend alerts for dedup/evidence and add allowlist_entries + blocklist_entries.

Revision ID: 0005_alerts_allowlist_blocklists
Revises: 0004_pg_trgm_domain_search
Create Date: 2026-12-18 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0005_alerts_allowlist_blocklists"
down_revision: str | None = "0004_pg_trgm_domain_search"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.add_column(
            sa.Column("detector_id", sa.String(length=64), nullable=False, server_default="")
        )
        batch_op.add_column(
            sa.Column("confidence", sa.Float(), nullable=False, server_default="0.8")
        )
        batch_op.add_column(
            sa.Column("evidence_event_ids", sa.JSON(), nullable=False, server_default="[]")
        )
        batch_op.add_column(
            sa.Column("dedup_key", sa.String(length=255), nullable=False, server_default="")
        )
        batch_op.add_column(
            sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1")
        )
        batch_op.add_column(
            sa.Column(
                "first_seen",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )
        batch_op.add_column(
            sa.Column(
                "last_seen",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.func.now(),
            )
        )
        batch_op.add_column(
            sa.Column("window_seconds", sa.Integer(), nullable=False, server_default="60")
        )
        batch_op.add_column(sa.Column("mitre_technique", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("updated_by", sa.String(length=120), nullable=True))
        batch_op.add_column(sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True))

    op.create_index("ix_alerts_detector_id", "alerts", ["detector_id"], unique=False)
    op.create_index("ix_alerts_dedup_key", "alerts", ["dedup_key"], unique=False)
    op.create_index("ix_alerts_last_seen", "alerts", ["last_seen"], unique=False)

    op.create_table(
        "allowlist_entries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("entry_type", sa.String(length=16), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_allowlist_entries")),
    )
    op.create_index(
        op.f("ix_allowlist_entries_entry_type"), "allowlist_entries", ["entry_type"], unique=False
    )
    op.create_index(op.f("ix_allowlist_entries_value"), "allowlist_entries", ["value"], unique=True)

    op.create_table(
        "blocklist_entries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("source", sa.String(length=120), nullable=False),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_blocklist_entries")),
    )
    op.create_index(
        op.f("ix_blocklist_entries_domain"), "blocklist_entries", ["domain"], unique=True
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_blocklist_entries_domain"), table_name="blocklist_entries")
    op.drop_table("blocklist_entries")

    op.drop_index(op.f("ix_allowlist_entries_value"), table_name="allowlist_entries")
    op.drop_index(op.f("ix_allowlist_entries_entry_type"), table_name="allowlist_entries")
    op.drop_table("allowlist_entries")

    op.drop_index("ix_alerts_last_seen", table_name="alerts")
    op.drop_index("ix_alerts_dedup_key", table_name="alerts")
    op.drop_index("ix_alerts_detector_id", table_name="alerts")
