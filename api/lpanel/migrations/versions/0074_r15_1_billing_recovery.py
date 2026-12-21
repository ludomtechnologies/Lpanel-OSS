"""Record billing cancellation intent and Checkout retries."""

import sqlalchemy as sa
from alembic import op

revision = "0074"
down_revision = "0073"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("accounts", sa.Column("billing_cancel_requested_at", sa.DateTime()))
    op.add_column("billing_invoices", sa.Column("cancel_requested_at", sa.DateTime()))
    op.add_column(
        "billing_invoices",
        sa.Column("checkout_retried", sa.Boolean(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("billing_invoices", "checkout_retried")
    op.drop_column("billing_invoices", "cancel_requested_at")
    op.drop_column("accounts", "billing_cancel_requested_at")
