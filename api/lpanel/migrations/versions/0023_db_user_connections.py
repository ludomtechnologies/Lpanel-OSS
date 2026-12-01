"""Limit concurrent MariaDB connections per database login."""

import sqlalchemy as sa
from alembic import op

revision = "0023"
down_revision = "0022"


def upgrade() -> None:
    op.add_column(
        "plans",
        sa.Column(
            "max_db_user_connections", sa.Integer(), nullable=False, server_default="20"
        ),
    )


def downgrade() -> None:
    op.drop_column("plans", "max_db_user_connections")
