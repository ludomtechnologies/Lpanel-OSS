"""Record the existing account targeted by a plan upgrade."""

import sqlalchemy as sa
from alembic import op

revision = "0019a"
down_revision = "0018"


def upgrade() -> None:
    op.add_column("orders", sa.Column("upgrade_account_id", sa.Integer()))


def downgrade() -> None:
    # Older releases could otherwise process a saved upgrade as a new account.
    if op.get_bind().scalar(
        sa.text("SELECT 1 FROM orders WHERE upgrade_account_id IS NOT NULL LIMIT 1")
    ):
        raise RuntimeError("Cannot downgrade a database with upgrade orders.")
    op.drop_column("orders", "upgrade_account_id")
