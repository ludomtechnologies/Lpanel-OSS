"""Add optional per-service limits for hosted runtimes and Redis."""

import sqlalchemy as sa
from alembic import op

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("plans", sa.Column("runtime_limits", sa.JSON(none_as_null=True)))


def downgrade() -> None:
    op.drop_column("plans", "runtime_limits")
