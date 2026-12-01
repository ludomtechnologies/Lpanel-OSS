"""Keep deleted account IDs from being reused."""

import sqlalchemy as sa
from alembic import op

revision = "0005a"
down_revision = "0004"


def upgrade() -> None:
    op.create_table(
        "account_id_sequence",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("last_id", sa.Integer(), nullable=False),
        sa.CheckConstraint("id = 1", name="account_id_sequence_singleton"),
    )
    op.execute(
        "INSERT INTO account_id_sequence (id, last_id) "
        "SELECT 1, COALESCE(MAX(id), 0) FROM accounts"
    )


def downgrade() -> None:
    op.drop_table("account_id_sequence")
