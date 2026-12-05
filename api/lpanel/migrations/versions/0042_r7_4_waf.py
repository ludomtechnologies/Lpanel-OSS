"""Persist per-site ModSecurity settings and pending updates."""

import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sites", sa.Column("waf", sa.JSON(none_as_null=True), nullable=True))
    op.add_column(
        "sites", sa.Column("pending_waf", sa.JSON(none_as_null=True), nullable=True)
    )


def downgrade() -> None:
    with op.batch_alter_table("sites") as batch:
        batch.drop_column("pending_waf")
        batch.drop_column("waf")
