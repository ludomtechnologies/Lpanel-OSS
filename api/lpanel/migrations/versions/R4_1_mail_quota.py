"""Add dedicated mail capacity to hosting plans."""

import sqlalchemy as sa
from alembic import op

revision = "r4_1_mail_quota"
down_revision = "r4_1_mail"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("plans", sa.Column("mail_quota_mb", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("plans", "mail_quota_mb")
