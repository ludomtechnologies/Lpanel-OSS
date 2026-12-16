"""Add per-plan hosted runtime permissions."""

import sqlalchemy as sa
from alembic import op

revision = "0070"
down_revision = "0069"
branch_labels = None
depends_on = None

_FLAGS = ("allow_node", "allow_python", "allow_redis")


def upgrade() -> None:
    for flag in _FLAGS:
        op.add_column(
            "plans", sa.Column(flag, sa.Boolean(), nullable=False, server_default="1")
        )


def downgrade() -> None:
    for flag in reversed(_FLAGS):
        op.drop_column("plans", flag)
