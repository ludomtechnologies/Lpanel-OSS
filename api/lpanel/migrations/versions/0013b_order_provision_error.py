"""Store the failure reason separately from an order's admin note."""

import sqlalchemy as sa
from alembic import op

revision = "0013b"
down_revision = "0012"


def upgrade() -> None:
    op.add_column("orders", sa.Column("provision_error", sa.String(), nullable=True))


def downgrade() -> None:
    op.drop_column("orders", "provision_error")
