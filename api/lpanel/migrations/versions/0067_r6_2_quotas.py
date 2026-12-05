"""Store hosting and reseller quota policy and account usage."""

import sqlalchemy as sa
from alembic import op

revision = "0067"
down_revision = "0066"


def upgrade() -> None:
    for table in ("plans", "resellers"):
        op.add_column(table, sa.Column("inode_limit", sa.Integer(), nullable=True))
        op.add_column(
            table,
            sa.Column(
                "dedicated_ips", sa.Integer(), server_default="0", nullable=False
            ),
        )
    op.add_column(
        "pending_account_creates", sa.Column("inode_limit", sa.Integer(), nullable=True)
    )
    op.add_column("accounts", sa.Column("hosting_quota", sa.JSON(), nullable=True))
    op.add_column(
        "accounts", sa.Column("hosting_quota_reservation", sa.JSON(), nullable=True)
    )
    op.add_column(
        "accounts", sa.Column("hosting_quota_dispatch", sa.JSON(), nullable=True)
    )
    # Existing accounts may still have the disk quota set at provisioning.
    op.execute(
        """
        UPDATE accounts
        SET hosting_quota_reservation = json_object(
            'disk_mb', provisioned_disk_mb, 'inode_limit', 0,
            'bandwidth_gb', 0, 'dedicated_ips', 0
        )
        WHERE provisioned_disk_mb > (SELECT disk_mb FROM plans WHERE id = plan_id)
        """
    )
    op.add_column("accounts", sa.Column("dedicated_ip", sa.String(), nullable=True))
    op.create_index(
        "uq_accounts_dedicated_ip", "accounts", ["dedicated_ip"], unique=True
    )
    op.create_table(
        "dedicated_ip_reservations",
        sa.Column("address", sa.String(), primary_key=True),
        sa.Column(
            "account_id",
            sa.Integer(),
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_dedicated_ip_reservations_account_id",
        "dedicated_ip_reservations",
        ["account_id"],
    )
    op.create_table(
        "reseller_bandwidth_usage",
        sa.Column("account_id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column(
            "reseller_id",
            sa.Integer(),
            sa.ForeignKey("resellers.user_id"),
            nullable=False,
        ),
        sa.Column("month", sa.String(), nullable=False),
        sa.Column("bytes_used", sa.Integer(), nullable=False),
    )
    op.create_index(
        "ix_reseller_bandwidth_usage_period",
        "reseller_bandwidth_usage",
        ["reseller_id", "month"],
    )


def downgrade() -> None:
    op.drop_table("reseller_bandwidth_usage")
    op.drop_table("dedicated_ip_reservations")
    op.drop_index("uq_accounts_dedicated_ip", table_name="accounts")
    op.drop_column("accounts", "dedicated_ip")
    op.drop_column("accounts", "hosting_quota_dispatch")
    op.drop_column("accounts", "hosting_quota_reservation")
    op.drop_column("accounts", "hosting_quota")
    op.drop_column("pending_account_creates", "inode_limit")
    for table in ("plans", "resellers"):
        op.drop_column(table, "dedicated_ips")
        op.drop_column(table, "inode_limit")
