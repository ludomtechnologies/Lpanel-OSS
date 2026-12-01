"""Keep signup requests separate from users, plans and orders until confirmed."""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"


def upgrade() -> None:
    op.create_table(
        "pending_signups",
        sa.Column("email", sa.String(), primary_key=True),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("primary_domain", sa.String(), nullable=False),
        sa.Column("plan_snapshot", sa.JSON(), nullable=False),
        sa.Column("confirm_only", sa.Boolean(), nullable=False),
        sa.Column("token_hash", sa.String(), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_pending_signups_expires_at", "pending_signups", ["expires_at"])
    # Old links cannot prove which terms the applicant reviewed.
    op.execute("DELETE FROM email_tokens WHERE signup_details IS NOT NULL")
    op.execute("""
        DELETE FROM orders
        WHERE status = 'pending' AND confirmed_at IS NULL
          AND user_id IN (SELECT id FROM users WHERE email_verified_at IS NULL)
          AND EXISTS (
              SELECT 1 FROM audit_log
              WHERE action = 'order.signup' AND target = 'order:' || orders.id
                AND audit_log.user_id = orders.user_id
          )
        """)


def downgrade() -> None:
    op.drop_table("pending_signups")
