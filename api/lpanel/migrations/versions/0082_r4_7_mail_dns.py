"""Store mail DNS publication and signing state."""

import sqlalchemy as sa
from alembic import op

revision = "0082"
down_revision = "0081"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mail_dns",
        sa.Column("generation", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("state", sa.JSON(), nullable=False),
        sa.Column("retry_at", sa.Integer(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("mail_dns")
