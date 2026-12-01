"""Persist phpMyAdmin update preferences and version feed state."""

import sqlalchemy as sa
from alembic import op

revision = "0019"
down_revision = "0012"


def upgrade() -> None:
    state = op.create_table(
        "phpmyadmin_update",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("auto_update", sa.Boolean(), nullable=False, server_default="1"),
        sa.Column("versions", sa.JSON(), nullable=False),
        sa.Column("checked_at", sa.DateTime()),
        sa.Column("check_failed", sa.Boolean(), nullable=False, server_default="0"),
        sa.CheckConstraint("id = 1", name="phpmyadmin_update_singleton"),
    )
    op.bulk_insert(state, [{"id": 1, "versions": []}])


def downgrade() -> None:
    op.drop_table("phpmyadmin_update")
