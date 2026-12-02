"""Cache account disk quota measurements for the panel."""

import sqlalchemy as sa
from alembic import op

revision = "0027"
down_revision = "0025"


def upgrade() -> None:
    op.add_column("accounts", sa.Column("database_quota", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("accounts", "database_quota")
