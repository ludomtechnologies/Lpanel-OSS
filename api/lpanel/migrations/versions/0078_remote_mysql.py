"""Add per-plan remote MariaDB access controls."""

import sqlalchemy as sa
from alembic import op

revision = "0078"
down_revision = "0077"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "plans",
        sa.Column(
            "allow_remote_mysql", sa.Boolean(), nullable=False, server_default="0"
        ),
    )
    op.add_column(
        "plans",
        sa.Column(
            "max_remote_mysql_sources", sa.Integer(), nullable=False, server_default="5"
        ),
    )


def downgrade() -> None:
    op.drop_column("plans", "max_remote_mysql_sources")
    op.drop_column("plans", "allow_remote_mysql")
