"""Track revisions of each hosting plan's Laravel limits."""

import sqlalchemy as sa
from alembic import op

revision = "0027a"
down_revision = "0026b"


def upgrade() -> None:
    op.add_column(
        "plans",
        sa.Column("laravel_revision", sa.Integer(), server_default="0", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("plans", "laravel_revision")
