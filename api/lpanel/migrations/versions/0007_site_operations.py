"""Persist site operations across interrupted agent calls."""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006a"


def upgrade() -> None:
    op.add_column("sites", sa.Column("pending_operation", sa.JSON()))
    op.create_table(
        "site_id_sequence",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("last_id", sa.Integer(), nullable=False),
        sa.CheckConstraint("id = 1", name="site_id_sequence_singleton"),
    )
    op.execute(
        "INSERT INTO site_id_sequence (id, last_id) "
        "SELECT 1, COALESCE(MAX(id), 0) FROM sites"
    )


def downgrade() -> None:
    op.drop_table("site_id_sequence")
    op.drop_column("sites", "pending_operation")
