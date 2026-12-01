"""Add client site domain assignments and shared-resource budgets."""

import sqlalchemy as sa
from alembic import op

revision = "0013a"
down_revision = "0012"


def upgrade() -> None:
    op.create_table(
        "site_domain_assignments",
        sa.Column(
            "account_id",
            sa.Integer,
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("domain", sa.String, primary_key=True),
    )
    op.create_table(
        "client_operation_budgets",
        sa.Column(
            "account_id",
            sa.Integer,
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("operation", sa.String, primary_key=True),
        sa.Column("attempts", sa.JSON, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("client_operation_budgets")
    op.drop_table("site_domain_assignments")
