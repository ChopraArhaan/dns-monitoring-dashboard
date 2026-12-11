"""Partitioned dns_events, composite indexes, and rollup tables.

Revision ID: 0002_partitioned_dns_events
Revises: 0001_initial_schema
Create Date: 2026-12-11 00:00:00.000000
"""

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa

from alembic import op

revision: str = "0002_partitioned_dns_events"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "postgresql":
        # Replace initial unpartitioned placeholder table with native RANGE-partitioned table.
        op.execute("DROP TABLE IF EXISTS dns_events CASCADE")
        op.execute("""
            CREATE TABLE dns_events (
                id SERIAL,
                event_id VARCHAR(64) NOT NULL,
                timestamp TIMESTAMPTZ NOT NULL,
                client_ip VARCHAR(128) NOT NULL,
                client_port INTEGER,
                server_ip VARCHAR(128),
                server_port INTEGER,
                qname VARCHAR(255) NOT NULL,
                qname_raw VARCHAR(255) NOT NULL DEFAULT '',
                qname_norm VARCHAR(255) NOT NULL DEFAULT '',
                qtype VARCHAR(16) NOT NULL DEFAULT 'A',
                rcode VARCHAR(32) NOT NULL DEFAULT 'NOERROR',
                txid INTEGER,
                protocol VARCHAR(8) NOT NULL DEFAULT 'UDP',
                latency_ms DOUBLE PRECISION,
                answers JSONB,
                flags JSONB,
                edns0 JSONB,
                packet_size INTEGER NOT NULL DEFAULT 0,
                ttl_min INTEGER,
                status VARCHAR(32) NOT NULL DEFAULT 'paired',
                sensor_id VARCHAR(64) NOT NULL DEFAULT 'local',
                PRIMARY KEY (id, timestamp),
                UNIQUE (event_id, timestamp)
            ) PARTITION BY RANGE (timestamp)
            """)
        op.execute("CREATE TABLE dns_events_default PARTITION OF dns_events DEFAULT")
        today = datetime.now(UTC).date()
        for offset in range(-1, 8):
            day = today + timedelta(days=offset)
            next_day = day + timedelta(days=1)
            pname = f"dns_events_{day.strftime('%Y_%m_%d')}"
            op.execute(
                f"CREATE TABLE IF NOT EXISTS {pname} PARTITION OF dns_events "
                f"FOR VALUES FROM ('{day.isoformat()}') TO ('{next_day.isoformat()}')"
            )
        op.execute("CREATE INDEX ix_dns_events_client_ts ON dns_events (client_ip, timestamp)")
        op.execute("CREATE INDEX ix_dns_events_qname_ts ON dns_events (qname_norm, timestamp)")
        op.execute("CREATE INDEX ix_dns_events_rcode_ts ON dns_events (rcode, timestamp)")
        op.execute("CREATE INDEX ix_dns_events_qtype_ts ON dns_events (qtype, timestamp)")
    else:
        with op.batch_alter_table("dns_events") as batch_op:
            batch_op.add_column(
                sa.Column("event_id", sa.String(length=64), nullable=False, server_default="")
            )
            batch_op.add_column(sa.Column("client_port", sa.Integer(), nullable=True))
            batch_op.add_column(sa.Column("server_ip", sa.String(length=128), nullable=True))
            batch_op.add_column(sa.Column("server_port", sa.Integer(), nullable=True))
            batch_op.add_column(
                sa.Column("qname_raw", sa.String(length=255), nullable=False, server_default="")
            )
            batch_op.add_column(
                sa.Column("qname_norm", sa.String(length=255), nullable=False, server_default="")
            )
            batch_op.add_column(sa.Column("flags", sa.JSON(), nullable=True))
            batch_op.add_column(sa.Column("edns0", sa.JSON(), nullable=True))
            batch_op.add_column(
                sa.Column("packet_size", sa.Integer(), nullable=False, server_default="0")
            )
            batch_op.add_column(sa.Column("ttl_min", sa.Integer(), nullable=True))
            batch_op.add_column(
                sa.Column("status", sa.String(length=32), nullable=False, server_default="paired")
            )
        op.create_index("ix_dns_events_event_id", "dns_events", ["event_id"], unique=True)
        op.create_index("ix_dns_events_client_ts", "dns_events", ["client_ip", "timestamp"])
        op.create_index("ix_dns_events_qname_ts", "dns_events", ["qname_norm", "timestamp"])
        op.create_index("ix_dns_events_rcode_ts", "dns_events", ["rcode", "timestamp"])
        op.create_index("ix_dns_events_qtype_ts", "dns_events", ["qtype", "timestamp"])

    for tbl in ("dns_rollups_1m", "dns_rollups_1h"):
        op.create_table(
            tbl,
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("bucket_start", sa.DateTime(timezone=True), nullable=False),
            sa.Column("qtype", sa.String(length=16), nullable=False),
            sa.Column("rcode", sa.String(length=32), nullable=False),
            sa.Column("event_count", sa.BigInteger(), nullable=False),
            sa.Column("nxdomain_count", sa.BigInteger(), nullable=False),
            sa.Column("p50_latency_ms", sa.Float(), nullable=True),
            sa.Column("p95_latency_ms", sa.Float(), nullable=True),
            sa.Column("p99_latency_ms", sa.Float(), nullable=True),
            sa.Column("top_domains", sa.JSON(), nullable=False),
            sa.Column("top_clients", sa.JSON(), nullable=False),
            sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{tbl}")),
        )
        op.create_index(op.f(f"ix_{tbl}_bucket_start"), tbl, ["bucket_start"], unique=False)


def downgrade() -> None:
    for tbl in ("dns_rollups_1h", "dns_rollups_1m"):
        op.drop_index(op.f(f"ix_{tbl}_bucket_start"), table_name=tbl)
        op.drop_table(tbl)

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TABLE IF EXISTS dns_events CASCADE")
    else:
        op.drop_index("ix_dns_events_qtype_ts", table_name="dns_events")
        op.drop_index("ix_dns_events_rcode_ts", table_name="dns_events")
        op.drop_index("ix_dns_events_qname_ts", table_name="dns_events")
        op.drop_index("ix_dns_events_client_ts", table_name="dns_events")
        op.drop_index("ix_dns_events_event_id", table_name="dns_events")
