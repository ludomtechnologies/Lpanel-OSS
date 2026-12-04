"""Add cron job limits and the site tools transaction state."""

import sqlalchemy as sa
from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "plans",
        sa.Column("max_cron_jobs", sa.Integer(), server_default="5", nullable=False),
    )
    op.add_column("sites", sa.Column("protected_paths", sa.JSON()))


def downgrade() -> None:
    op.drop_column("sites", "protected_paths")
    op.drop_column("plans", "max_cron_jobs")
