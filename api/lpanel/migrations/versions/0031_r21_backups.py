"""Track hosting account backup archives and schedules."""

import sqlalchemy as sa
from alembic import op

revision = "r21_backups"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "account_backups",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("account_id", sa.Integer(), nullable=False),
        sa.Column("job_id", sa.Integer(), sa.ForeignKey("jobs.id"), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("databases", sa.JSON(), nullable=False),
        sa.Column("remote_status", sa.String(), nullable=False),
        sa.Column("removing", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.UniqueConstraint("job_id"),
    )
    op.create_index("ix_account_backups_account_id", "account_backups", ["account_id"])
    op.create_table(
        "account_backup_schedules",
        sa.Column(
            "account_id",
            sa.Integer(),
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("frequency", sa.String(), nullable=False),
        sa.Column("keep", sa.Integer(), nullable=False),
        sa.Column("next_run_at", sa.DateTime(), nullable=True),
        sa.CheckConstraint("frequency IN ('disabled', 'daily', 'weekly')"),
        sa.CheckConstraint("keep BETWEEN 1 AND 30"),
    )
    op.create_index(
        "ix_account_backup_schedules_next_run_at",
        "account_backup_schedules",
        ["next_run_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_account_backup_schedules_next_run_at", table_name="account_backup_schedules"
    )
    op.drop_table("account_backup_schedules")
    op.drop_index("ix_account_backups_account_id", table_name="account_backups")
    op.drop_table("account_backups")
