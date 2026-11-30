"""Initial schema: clients, dns_events, alerts.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-01 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "clients",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ip_address", sa.String(length=128), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("query_count", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_clients")),
    )
    op.create_index(op.f("ix_clients_ip_address"), "clients", ["ip_address"], unique=True)

    op.create_table(
        "dns_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("client_ip", sa.String(length=128), nullable=False),
        sa.Column("qname", sa.String(length=255), nullable=False),
        sa.Column("qtype", sa.String(length=16), nullable=False),
        sa.Column("rcode", sa.String(length=32), nullable=False),
        sa.Column("txid", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=8), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=True),
        sa.Column("answers", sa.JSON(), nullable=True),
        sa.Column("sensor_id", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_dns_events")),
    )
    op.create_index(op.f("ix_dns_events_client_ip"), "dns_events", ["client_ip"], unique=False)
    op.create_index(op.f("ix_dns_events_qname"), "dns_events", ["qname"], unique=False)
    op.create_index(op.f("ix_dns_events_timestamp"), "dns_events", ["timestamp"], unique=False)

    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("detector", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("client_ip", sa.String(length=128), nullable=True),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
    )
    op.create_index(op.f("ix_alerts_client_ip"), "alerts", ["client_ip"], unique=False)
    op.create_index(op.f("ix_alerts_created_at"), "alerts", ["created_at"], unique=False)
    op.create_index(op.f("ix_alerts_detector"), "alerts", ["detector"], unique=False)
    op.create_index(op.f("ix_alerts_domain"), "alerts", ["domain"], unique=False)
    op.create_index(op.f("ix_alerts_status"), "alerts", ["status"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_alerts_status"), table_name="alerts")
    op.drop_index(op.f("ix_alerts_domain"), table_name="alerts")
    op.drop_index(op.f("ix_alerts_detector"), table_name="alerts")
    op.drop_index(op.f("ix_alerts_created_at"), table_name="alerts")
    op.drop_index(op.f("ix_alerts_client_ip"), table_name="alerts")
    op.drop_table("alerts")

    op.drop_index(op.f("ix_dns_events_timestamp"), table_name="dns_events")
    op.drop_index(op.f("ix_dns_events_qname"), table_name="dns_events")
    op.drop_index(op.f("ix_dns_events_client_ip"), table_name="dns_events")
    op.drop_table("dns_events")

    op.drop_index(op.f("ix_clients_ip_address"), table_name="clients")
    op.drop_table("clients")
