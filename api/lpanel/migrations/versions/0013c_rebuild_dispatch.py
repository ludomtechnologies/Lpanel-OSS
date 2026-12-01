"""Keep a rebuild dispatch deadline across CLI and API process exits."""

import sqlalchemy as sa
from alembic import op

revision = "0013c"
down_revision = "0012"


def upgrade() -> None:
    op.create_table(
        "rebuild_dispatch",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("boot_id", sa.String(), nullable=False),
        sa.Column("deadline_ns", sa.Integer(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("rebuild_dispatch")
