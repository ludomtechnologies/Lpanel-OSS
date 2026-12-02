"""Store the encrypted one-time credential for queued app installations."""

import sqlalchemy as sa
from alembic import op

revision = "0025c"
down_revision = "0024"


def upgrade() -> None:
    op.add_column(
        "jobs", sa.Column("app_install_credential", sa.String(), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("jobs", "app_install_credential")
