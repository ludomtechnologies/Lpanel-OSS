"""Track PayPal capture evidence and subscription status timestamps."""

import sqlalchemy as sa
from alembic import op

revision = "0077"
down_revision = "0076"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("paypal_checkouts", sa.Column("order_client_id", sa.String()))
    op.add_column("paypal_checkouts", sa.Column("capture_id", sa.String()))
    op.add_column(
        "paypal_checkouts", sa.Column("subscription_status_at", sa.DateTime())
    )


def downgrade() -> None:
    op.drop_column("paypal_checkouts", "subscription_status_at")
    op.drop_column("paypal_checkouts", "capture_id")
    op.drop_column("paypal_checkouts", "order_client_id")
