"""Store bounded server metrics, uptime totals, and incidents for R8.1."""

import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "monitoring_servers",
        sa.Column("key", sa.String, primary_key=True),
        sa.Column("label", sa.String, nullable=False),
        sa.Column("sampled_at", sa.Integer, nullable=False),
        sa.Column("alerts", sa.JSON, nullable=False),
        sa.Column("latest", sa.JSON, nullable=False),
    )
    op.create_index(
        "ix_monitoring_servers_sampled_at", "monitoring_servers", ["sampled_at"]
    )
    op.create_table(
        "monitoring_buckets",
        sa.Column(
            "server",
            sa.String,
            sa.ForeignKey("monitoring_servers.key", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("step", sa.Integer, primary_key=True),
        sa.Column("start", sa.Integer, primary_key=True),
        sa.Column("values", sa.JSON, nullable=False),
    )
    op.create_index(
        "ix_monitoring_buckets_retention", "monitoring_buckets", ["step", "start"]
    )
    op.create_table(
        "monitoring_targets",
        sa.Column("key", sa.String, primary_key=True),
        sa.Column(
            "site_id",
            sa.Integer,
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            unique=True,
        ),
        sa.Column("checked_at", sa.Integer, nullable=False),
        sa.Column("up", sa.Boolean),
        sa.Column("reason", sa.String, nullable=False),
        sa.Column("incident_start", sa.Integer),
    )
    op.create_table(
        "monitoring_months",
        sa.Column(
            "target",
            sa.String,
            sa.ForeignKey("monitoring_targets.key", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("month", sa.String, primary_key=True),
        sa.Column("up_seconds", sa.Integer, nullable=False),
        sa.Column("observed_seconds", sa.Integer, nullable=False),
    )
    op.create_index("ix_monitoring_months_month", "monitoring_months", ["month"])
    op.create_table(
        "monitoring_incidents",
        sa.Column(
            "target",
            sa.String,
            sa.ForeignKey("monitoring_targets.key", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("started_at", sa.Integer, primary_key=True),
        sa.Column("ended_at", sa.Integer),
        sa.Column("recovery_observed", sa.Boolean),
        sa.Column("reason", sa.String, nullable=False),
    )
    op.create_index("ix_monitoring_incidents_end", "monitoring_incidents", ["ended_at"])


def downgrade() -> None:
    for table in ("incidents", "months", "targets", "buckets", "servers"):
        op.drop_table(f"monitoring_{table}")
