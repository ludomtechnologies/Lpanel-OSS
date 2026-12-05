"""Track first offsite attempts independently of the retry counter."""

import sqlalchemy as sa
from alembic import op

revision = "0052"
down_revision = "0051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "account_backups",
        sa.Column("remote_attempted", sa.Boolean(), server_default="0", nullable=False),
    )
    op.execute(
        "UPDATE account_backups SET remote_attempted = 1 "
        "WHERE remote_attempts > 0 OR remote_status IN ('uploaded', 'failed')"
    )


def downgrade() -> None:
    op.drop_column("account_backups", "remote_attempted")
