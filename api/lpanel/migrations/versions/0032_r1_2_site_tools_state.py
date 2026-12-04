"""Store committed and pending site-tool rules, including directory hashes."""

import sqlalchemy as sa
from alembic import op

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sites", sa.Column("site_tools", sa.JSON()))
    op.add_column("sites", sa.Column("pending_site_tools", sa.JSON()))


def downgrade() -> None:
    op.drop_column("sites", "pending_site_tools")
    op.drop_column("sites", "site_tools")
