"""Track imported site identity and held DNS zones."""

import sqlalchemy as sa
from alembic import op

revision = "0073"
down_revision = "0072"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sites", sa.Column("cpanel_import_id", sa.Integer()))
    op.add_column("sites", sa.Column("dns_import_hold", sa.JSON()))


def downgrade() -> None:
    op.drop_column("sites", "dns_import_hold")
    op.drop_column("sites", "cpanel_import_id")
