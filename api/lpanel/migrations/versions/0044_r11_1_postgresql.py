"""Track the engine of each managed database."""

import sqlalchemy as sa
from alembic import op

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "databases",
        sa.Column(
            "engine",
            sa.String(),
            sa.CheckConstraint(
                "engine IN ('mariadb', 'postgresql')", name="database_engine"
            ),
            nullable=False,
            server_default="mariadb",
        ),
    )


def downgrade() -> None:
    # Older releases understand every surviving row as a MariaDB database.
    if op.get_bind().scalar(
        sa.text("SELECT 1 FROM databases WHERE engine = 'postgresql' LIMIT 1")
    ):
        raise RuntimeError(
            "Delete PostgreSQL databases before downgrading this schema."
        )
    op.drop_column("databases", "engine")
