"""Deduplicate Guard alerts across interrupted scans."""

import sqlalchemy as sa
from alembic import op

revision = "R7_1_guard_alerts"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "guard_alerts",
        sa.Column("finding_id", sa.String(32), primary_key=True),
        sa.Column(
            "account_id",
            sa.Integer(),
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            nullable=False,
        ),
    )
    op.create_index("ix_guard_alerts_account_id", "guard_alerts", ["account_id"])


def downgrade() -> None:
    op.drop_table("guard_alerts")
