"""Persist checkout attempts and allow historical void invoices."""

import sqlalchemy as sa
from alembic import op

revision = "0086"
down_revision = "0085"
branch_labels = None
depends_on = None

NAMES = {"uq": "uq_%(table_name)s_%(column_0_name)s"}


def upgrade() -> None:
    op.create_table(
        "checkout_attempts",
        sa.Column("token", sa.String(), primary_key=True),
        sa.Column(
            "invoice_id",
            sa.Integer(),
            sa.ForeignKey("billing_invoices.id"),
            nullable=False,
        ),
        sa.Column("test_mode", sa.Boolean(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("return_url", sa.String()),
        sa.Column("session_id", sa.String(), unique=True),
        sa.Column("outcome", sa.String()),
        sa.Column("late_paid_at", sa.DateTime()),
        sa.CheckConstraint(
            "outcome IS NULL OR outcome IN ('paid', 'expired', 'refused')",
            name="ck_checkout_outcome",
        ),
        sa.CheckConstraint(
            "outcome NOT IN ('paid', 'expired') OR session_id IS NOT NULL",
            name="ck_checkout_session",
        ),
    )
    op.create_index(
        "uq_checkout_active_invoice",
        "checkout_attempts",
        ["invoice_id"],
        unique=True,
        sqlite_where=sa.text("outcome IS NULL"),
    )
    op.create_index(
        "ix_checkout_recovery", "checkout_attempts", ["outcome", "started_at"]
    )
    op.execute("""
        INSERT INTO checkout_attempts (token, invoice_id, test_mode, started_at, session_id, outcome)
        SELECT checkout_token, id, test_mode, checkout_started_at, checkout_session_id,
               CASE WHEN paid_at IS NOT NULL THEN 'paid'
                    WHEN voided_at IS NOT NULL THEN 'refused' END
        FROM billing_invoices
        WHERE checkout_token IS NOT NULL AND checkout_started_at IS NOT NULL
    """)
    op.add_column("orders", sa.Column("billing_closing_at", sa.DateTime()))
    op.execute("""
        UPDATE orders SET billing_closing_at = (
            SELECT cancel_requested_at FROM billing_invoices
            WHERE order_id = orders.id AND voided_at IS NULL
        )
        WHERE status = 'pending'
    """)
    with op.batch_alter_table(
        "billing_invoices",
        naming_convention=NAMES,
        table_kwargs={"sqlite_autoincrement": True},
    ) as batch:
        batch.drop_constraint("uq_billing_invoices_order_id", type_="unique")
        batch.drop_constraint("uq_billing_invoices_account_id", type_="unique")
        batch.drop_constraint("uq_billing_invoices_checkout_session_id", type_="unique")
        batch.drop_column("checkout_token")
        batch.drop_column("checkout_started_at")
        batch.drop_column("checkout_session_id")
        batch.drop_column("checkout_retried")
        batch.add_column(
            sa.Column(
                "paid_needs_refund", sa.Boolean(), nullable=False, server_default="0"
            )
        )
    op.execute("""
        UPDATE billing_invoices
        SET paid_needs_refund = 1, auto_approve = 0
        WHERE paid_at IS NOT NULL AND (
            cancel_requested_at <= paid_at
            OR (
                renewal_due_on IS NOT NULL AND EXISTS (
                    SELECT 1 FROM audit_log
                    WHERE action = 'billing.account_cancellation_requested'
                      AND target = 'account:' || billing_invoices.account_id
                      AND created_at <= billing_invoices.paid_at
                )
            )
        )
    """)
    op.execute("""
        INSERT INTO audit_log (action, target, details)
        SELECT 'billing.invoice_paid_needs_refund', 'invoice:' || id,
               '{"reason":"Checkout was paid after cancellation was requested"}'
        FROM billing_invoices WHERE paid_needs_refund = 1
    """)
    op.create_index(
        "uq_billing_current_order",
        "billing_invoices",
        ["order_id"],
        unique=True,
        sqlite_where=sa.text("voided_at IS NULL"),
    )
    op.create_index(
        "uq_billing_current_renewal",
        "billing_invoices",
        ["account_id", "renewal_due_on"],
        unique=True,
        sqlite_where=sa.text("voided_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_billing_current_order", table_name="billing_invoices")
    op.drop_index("uq_billing_current_renewal", table_name="billing_invoices")
    # Keep historical void invoice numbers and documents on a downgrade.
    op.execute("""
        UPDATE billing_invoices SET order_id = NULL, renewal_due_on = NULL
        WHERE voided_at IS NOT NULL
    """)
    with op.batch_alter_table(
        "billing_invoices", table_kwargs={"sqlite_autoincrement": True}
    ) as batch:
        batch.create_unique_constraint("uq_billing_invoices_order_id", ["order_id"])
        batch.create_unique_constraint(
            "uq_billing_invoices_account_id", ["account_id", "renewal_due_on"]
        )
        batch.create_unique_constraint(
            "uq_billing_invoices_checkout_session_id", ["checkout_session_id"]
        )
        batch.add_column(sa.Column("checkout_token", sa.String()))
        batch.add_column(sa.Column("checkout_started_at", sa.DateTime()))
        batch.add_column(sa.Column("checkout_session_id", sa.String()))
        batch.add_column(
            sa.Column(
                "checkout_retried", sa.Boolean(), nullable=False, server_default="0"
            )
        )
        batch.drop_column("paid_needs_refund")
    op.execute("""
        UPDATE billing_invoices
        SET (checkout_token, checkout_started_at, checkout_session_id) = (
            SELECT token, started_at, session_id FROM checkout_attempts
            WHERE invoice_id = billing_invoices.id AND (outcome IS NULL OR outcome = 'paid')
            ORDER BY started_at DESC LIMIT 1
        )
    """)
    op.drop_column("orders", "billing_closing_at")
    op.drop_table("checkout_attempts")
