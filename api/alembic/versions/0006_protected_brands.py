"""Add protected_brands table for typosquatting and homograph detection.

Revision ID: 0006_protected_brands
Revises: 0005_alerts_allowlist_blocklists
Create Date: 2026-12-19 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0006_protected_brands"
down_revision: str | None = "0005_alerts_allowlist_blocklists"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "protected_brands",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_protected_brands")),
    )
    op.create_index(op.f("ix_protected_brands_domain"), "protected_brands", ["domain"], unique=True)


def downgrade() -> None:
    op.drop_index(op.f("ix_protected_brands_domain"), table_name="protected_brands")
    op.drop_table("protected_brands")
