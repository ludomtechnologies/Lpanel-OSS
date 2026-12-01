"""Track explicit order confirmation and the revision reviewed by admins."""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014a"


def upgrade() -> None:
    # Existing mailbox verification cannot establish which token was redeemed.
    op.add_column("orders", sa.Column("confirmed_at", sa.DateTime(), nullable=True))
    op.add_column(
        "orders",
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
    )


def downgrade() -> None:
    op.drop_column("orders", "revision")
    op.drop_column("orders", "confirmed_at")
