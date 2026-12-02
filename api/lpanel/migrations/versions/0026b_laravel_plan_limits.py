"""Store the Laravel scheduler and worker limits for each hosting plan."""

import sqlalchemy as sa
from alembic import op

revision = "0026b"
down_revision = "0025c"


def upgrade() -> None:
    op.add_column("plans", sa.Column("laravel_limits", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("plans", "laravel_limits")
