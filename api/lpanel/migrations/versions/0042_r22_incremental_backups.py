"""Track the full archive required by each incremental backup."""

import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("account_backups", sa.Column("base_archive", sa.String()))


def downgrade() -> None:
    op.drop_column("account_backups", "base_archive")
