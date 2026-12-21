"""Record staging site relationships and their database pairs."""

import sqlalchemy as sa
from alembic import op

revision = "0079"
down_revision = "0078"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sites", sa.Column("staging_copy", sa.JSON(none_as_null=True)))


def downgrade() -> None:
    op.drop_column("sites", "staging_copy")
