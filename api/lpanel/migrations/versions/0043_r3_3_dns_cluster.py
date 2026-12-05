"""Track joined-node DNS replicas and pending withdrawals."""

import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dns_replicas",
        sa.Column(
            "domain",
            sa.String(),
            sa.ForeignKey("dns_zones.domain", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column(
            "node_id",
            sa.String(),
            sa.ForeignKey("nodes.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("nameserver", sa.String(), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("serial", sa.Integer()),
        sa.Column("served_nameservers", sa.JSON(none_as_null=True)),
        sa.Column("retry_at", sa.Float(), nullable=False),
        sa.Column("advertisement_epoch", sa.Integer()),
        sa.Column("removal_epoch", sa.Integer()),
        sa.Column("retire_at", sa.Float()),
        sa.Column("lag_deadline", sa.Float()),
        sa.Column("lease_until", sa.Integer()),
        sa.Column("possible_nameservers", sa.JSON(none_as_null=True)),
        sa.Column("dnskeys", sa.JSON(none_as_null=True)),
        sa.Column("signature_expires_at", sa.Integer()),
        sa.Column("dnskey_seen_at", sa.JSON(none_as_null=True)),
        sa.Column("error", sa.String()),
        sa.Column("signing_ds", sa.String()),
        sa.Column("ds_available_at", sa.Integer()),
    )
    op.create_index("ix_dns_replicas_node_id", "dns_replicas", ["node_id"])


def downgrade() -> None:
    if op.get_bind().scalar(sa.text("SELECT 1 FROM dns_replicas LIMIT 1")):
        raise RuntimeError("Withdraw DNS replicas before downgrading the database.")
    op.drop_table("dns_replicas")
