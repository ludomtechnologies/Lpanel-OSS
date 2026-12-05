"""Persist per-site ModSecurity settings and pending updates."""

import sqlalchemy as sa
from alembic import op

revision = "0058"
down_revision = "0057"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sites", sa.Column("waf", sa.JSON(none_as_null=True), nullable=True))
    op.add_column(
        "sites", sa.Column("pending_waf", sa.JSON(none_as_null=True), nullable=True)
    )


def downgrade() -> None:
    # Rebuilding sites would invalidate mail-tracking triggers and foreign keys.
    op.drop_column("sites", "pending_waf")
    op.drop_column("sites", "waf")
