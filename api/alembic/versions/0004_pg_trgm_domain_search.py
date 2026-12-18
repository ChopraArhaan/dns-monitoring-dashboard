"""Add pg_trgm GIN index on dns_events.qname_norm for fast LIKE/pattern search.

Revision ID: 0004_pg_trgm_domain_search
Revises: 0003_saved_views_and_indexes
Create Date: 2026-12-18 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004_pg_trgm_domain_search"
down_revision: str | None = "0003_saved_views_and_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_dns_events_qname_trgm "
            "ON dns_events USING gin (qname_norm gin_trgm_ops)"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP INDEX IF EXISTS ix_dns_events_qname_trgm")
