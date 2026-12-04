"""Add dedicated mail capacity to hosting plans."""

import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("plans", sa.Column("mail_quota_mb", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("plans", "mail_quota_mb")
