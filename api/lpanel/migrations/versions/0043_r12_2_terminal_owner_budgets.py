"""Track browser terminal opens across a client's hosting accounts."""

import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "terminal_owner_budgets",
        sa.Column(
            "user_id",
            sa.Integer,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("attempts", sa.JSON, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("terminal_owner_budgets")
