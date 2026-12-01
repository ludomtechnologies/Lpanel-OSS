"""Record order-specific signup confirmation and admin review revisions."""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"


def upgrade() -> None:
    op.add_column(
        "orders", sa.Column("signup_confirmation", sa.String(), nullable=True)
    )
    op.add_column(
        "orders",
        sa.Column("revision", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("orders", "revision")
    op.drop_column("orders", "signup_confirmation")
