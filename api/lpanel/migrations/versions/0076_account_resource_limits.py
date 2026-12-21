"""Add optional account resource limits to plans."""

import sqlalchemy as sa
from alembic import op

revision = "0076"
down_revision = "0075"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("plans", sa.Column("resource_limits", sa.JSON(none_as_null=True)))


def downgrade() -> None:
    op.drop_column("plans", "resource_limits")
