"""Track account deletion across agent calls and API restarts."""

import sqlalchemy as sa
from alembic import op

revision = "0006a"
down_revision = "0005a"


def upgrade() -> None:
    op.add_column(
        "accounts",
        sa.Column("deletion_pending", sa.Boolean(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("accounts", "deletion_pending")
