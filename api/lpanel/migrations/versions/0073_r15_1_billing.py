"""Add hosting invoices and Stripe payment state."""

import sqlalchemy as sa
from alembic import op

revision = "0073"
down_revision = "0072"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "billing_invoices",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_id", sa.Integer(), nullable=False),
        sa.Column("account_id", sa.Integer()),
        sa.Column("order_id", sa.Integer(), unique=True),
        sa.Column("issuer_name", sa.String(), nullable=False),
        sa.Column("customer_name", sa.String(), nullable=False),
        sa.Column("customer_email", sa.String(), nullable=False),
        sa.Column("description", sa.String(), nullable=False),
        sa.Column("currency", sa.String(), nullable=False),
        sa.Column("subtotal_cents", sa.Integer(), nullable=False),
        sa.Column("tax_basis_points", sa.Integer(), nullable=False),
        sa.Column("tax_cents", sa.Integer(), nullable=False),
        sa.Column("total_cents", sa.Integer(), nullable=False),
        sa.Column("issued_at", sa.DateTime(), nullable=False),
        sa.Column("due_on", sa.Date(), nullable=False),
        sa.Column("billing_period", sa.String(), nullable=False),
        sa.Column("period_start", sa.Date()),
        sa.Column("period_end", sa.Date()),
        sa.Column("renewal_due_on", sa.Date()),
        sa.Column("test_mode", sa.Boolean(), nullable=False),
        sa.Column("paid_at", sa.DateTime()),
        sa.Column("voided_at", sa.DateTime()),
        sa.Column("auto_approve", sa.Boolean(), server_default="0", nullable=False),
        sa.Column("domain_token", sa.String()),
        sa.Column("domain_verified_at", sa.DateTime()),
        sa.Column("domain_checked_at", sa.DateTime()),
        sa.Column("checkout_token", sa.String()),
        sa.Column("checkout_started_at", sa.DateTime()),
        sa.Column("checkout_session_id", sa.String(), unique=True),
        sa.UniqueConstraint("account_id", "renewal_due_on"),
        sqlite_autoincrement=True,
    )
    op.create_index(
        "ix_billing_invoices_owner_id_id", "billing_invoices", ["owner_id", "id"]
    )
    op.create_index(
        "ix_billing_invoices_paid_at_due_on", "billing_invoices", ["paid_at", "due_on"]
    )
    op.create_table(
        "billing_schedules",
        sa.Column(
            "account_id",
            sa.Integer(),
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("anchor_day", sa.Integer(), nullable=False),
        sa.Column("next_due_on", sa.Date(), nullable=False),
    )
    op.create_index(
        "ix_billing_schedules_next_due_on", "billing_schedules", ["next_due_on"]
    )
    op.create_table(
        "stripe_customers",
        sa.Column("owner_id", sa.Integer(), primary_key=True),
        sa.Column("test_mode", sa.Boolean(), primary_key=True),
        sa.Column("request_id", sa.String(), nullable=False),
        sa.Column("customer_id", sa.String()),
        sa.UniqueConstraint("test_mode", "customer_id"),
    )
    op.create_table(
        "stripe_events",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "invoice_id",
            sa.Integer(),
            sa.ForeignKey("billing_invoices.id"),
            nullable=False,
        ),
        sa.Column("received_at", sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("stripe_events")
    op.drop_table("stripe_customers")
    op.drop_table("billing_schedules")
    op.drop_table("billing_invoices")
