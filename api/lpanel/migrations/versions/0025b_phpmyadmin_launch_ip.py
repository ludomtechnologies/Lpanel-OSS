"""Preserve the browser's IP across the private phpMyAdmin exchange."""

import sqlalchemy as sa
from alembic import op

revision = "0025b"
down_revision = "0024"


def upgrade() -> None:
    op.add_column(
        "phpmyadmin_tokens", sa.Column("launch_ip", sa.String(), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("phpmyadmin_tokens", "launch_ip")
