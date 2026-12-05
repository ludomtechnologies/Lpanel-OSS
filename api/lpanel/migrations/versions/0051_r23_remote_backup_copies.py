"""Track remote backup uploads and retention independently of local archives."""

import sqlalchemy as sa
from alembic import op

revision = "0051"
down_revision = "0050"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "account_backups",
        sa.Column("remote_attempts", sa.Integer(), server_default="0", nullable=False),
    )
    op.add_column("account_backups", sa.Column("remote_retry_at", sa.DateTime()))
    op.add_column("account_backups", sa.Column("remote_upload_until", sa.DateTime()))
    op.create_table(
        "remote_backup_copies",
        sa.Column("destination", sa.String(), primary_key=True),
        sa.Column("archive_id", sa.String(), primary_key=True),
        sa.Column("account_id", sa.Integer(), nullable=False),
        sa.Column("job_id", sa.Integer(), nullable=False),
        sa.Column("base_archive", sa.String()),
        sa.Column("file_id", sa.String()),
        sa.Column("verified", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("retry_at", sa.DateTime()),
    )
    op.create_index(
        "ix_remote_backup_copies_account",
        "remote_backup_copies",
        ["destination", "account_id", "job_id"],
    )
    op.create_index(
        "ix_remote_backup_copies_base",
        "remote_backup_copies",
        ["destination", "base_archive"],
    )


def downgrade() -> None:
    op.drop_table("remote_backup_copies")
    op.drop_column("account_backups", "remote_upload_until")
    op.drop_column("account_backups", "remote_retry_at")
    op.drop_column("account_backups", "remote_attempts")
