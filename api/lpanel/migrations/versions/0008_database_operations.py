"""Persist database operations and prevent reuse of deleted database IDs."""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"


def upgrade() -> None:
    with op.batch_alter_table(
        "databases", recreate="always", table_kwargs={"sqlite_autoincrement": True}
    ) as batch:
        batch.add_column(sa.Column("pending_operation", sa.JSON()))


def downgrade() -> None:
    with op.batch_alter_table("databases", recreate="always") as batch:
        batch.drop_column("pending_operation")
