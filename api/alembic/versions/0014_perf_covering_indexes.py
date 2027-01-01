"""Add covering indexes from 10M-row EXPLAIN (ANALYZE, BUFFERS) measurements.

Revision ID: 0014_perf_covering_indexes
Revises: 0013_multisensor_leader
Create Date: 2027-01-01 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0014_perf_covering_indexes"
down_revision: str | None = "0013_multisensor_leader"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # Q4: 7d client_ip drill-down GROUP BY qname_norm (avoid 49k heap reads -> Index-Only Scan)
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_dns_events_client_ts_qname "
            "ON dns_events (client_ip, timestamp) INCLUDE (qname_norm)"
        )
        # Q5: 1h overview aggregate & timestamp-range scan (avoid misusing qtype_timestamp index)
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_dns_events_ts_overview "
            "ON dns_events (timestamp) INCLUDE (client_ip, qname_norm, qtype, rcode, latency_ms)"
        )
    else:
        op.create_index(
            "ix_dns_events_client_ts_qname",
            "dns_events",
            ["client_ip", "timestamp", "qname_norm"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP INDEX IF EXISTS ix_dns_events_ts_overview")
        op.execute("DROP INDEX IF EXISTS ix_dns_events_client_ts_qname")
    else:
        op.drop_index("ix_dns_events_client_ts_qname", table_name="dns_events")
