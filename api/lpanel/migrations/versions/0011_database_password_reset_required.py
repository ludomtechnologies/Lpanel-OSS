"""Track database credentials that need rotation after reconciliation."""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"


def upgrade() -> None:
    op.create_table(
        "account_create_fences",
        sa.Column("username", sa.String(), primary_key=True),
        sa.Column("boot_id", sa.String(), nullable=False),
        sa.Column("deadline_ns", sa.Integer(), nullable=False),
    )
    op.add_column(
        "databases",
        sa.Column(
            "password_reset_required", sa.Boolean(), nullable=False, server_default="0"
        ),
    )


def downgrade() -> None:
    op.drop_column("databases", "password_reset_required")
    op.drop_table("account_create_fences")
