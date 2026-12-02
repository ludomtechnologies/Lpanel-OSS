"""Extend plan revisions to all fields and store the expiring app password handoff."""

import sqlalchemy as sa
from alembic import op

revision = "0028"
down_revision = "0027a"


def upgrade() -> None:
    op.alter_column("plans", "laravel_revision", new_column_name="revision")
    op.add_column("jobs", sa.Column("app_install_handoff", sa.String(), nullable=True))
    op.add_column(
        "jobs",
        sa.Column("app_install_handoff_expires_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("jobs", "app_install_handoff_expires_at")
    op.drop_column("jobs", "app_install_handoff")
    op.alter_column("plans", "revision", new_column_name="laravel_revision")
