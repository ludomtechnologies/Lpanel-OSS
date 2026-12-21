"""Track PayPal checkout, billing entries, reminders and billing suspensions."""

import sqlalchemy as sa
from alembic import op

revision = "0076"
down_revision = "0075"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("accounts", sa.Column("billing_suspension", sa.String()))
    op.create_table(
        "paypal_checkouts",
        sa.Column("token", sa.String(), primary_key=True),
        sa.Column(
            "invoice_id",
            sa.Integer(),
            sa.ForeignKey("billing_invoices.id"),
            nullable=False,
        ),
        sa.Column("subscription_account_id", sa.Integer()),
        sa.Column("test_mode", sa.Boolean(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("provider_id", sa.String()),
        sa.Column("approval_url", sa.String()),
        sa.Column("plan_id", sa.String()),
        sa.UniqueConstraint("test_mode", "provider_id"),
    )
    op.create_index(
        "ix_paypal_checkouts_invoice_id", "paypal_checkouts", ["invoice_id"]
    )
    for index, column in (
        ("uq_paypal_open_invoice", "invoice_id"),
        ("uq_paypal_open_subscription", "subscription_account_id"),
    ):
        op.create_index(
            index,
            "paypal_checkouts",
            [column],
            unique=True,
            sqlite_where=sa.text("state != 'closed'"),
        )
    op.create_table(
        "paypal_events",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("test_mode", sa.Boolean(), primary_key=True),
        sa.Column("received_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "billing_entries",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "invoice_id",
            sa.Integer(),
            sa.ForeignKey("billing_invoices.id"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("method", sa.String(), nullable=False),
        sa.Column("reference", sa.String(), nullable=False),
        sa.Column("test_mode", sa.Boolean(), nullable=False),
        sa.Column("currency", sa.String(), nullable=False),
        sa.Column("amount_cents", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("needs_review", sa.Boolean(), nullable=False, server_default="0"),
        sa.Column("note", sa.String()),
        sa.Column("related_reference", sa.String()),
        sa.Column("resolved_at", sa.DateTime()),
        sa.UniqueConstraint("method", "kind", "reference", "test_mode"),
    )
    op.create_index("ix_billing_entries_invoice_id", "billing_entries", ["invoice_id"])
    op.create_table(
        "billing_reminders",
        sa.Column(
            "invoice_id",
            sa.Integer(),
            sa.ForeignKey("billing_invoices.id"),
            primary_key=True,
        ),
        sa.Column("phase", sa.String(), primary_key=True),
    )


def downgrade() -> None:
    op.drop_table("billing_reminders")
    op.drop_table("billing_entries")
    op.drop_table("paypal_events")
    op.drop_table("paypal_checkouts")
    op.drop_column("accounts", "billing_suspension")
