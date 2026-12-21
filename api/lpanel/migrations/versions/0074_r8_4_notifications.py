"""Add per-user notification preferences and durable deliveries."""

import sqlalchemy as sa
from alembic import op

revision = "0074"
down_revision = "0073"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("monitoring_targets", sa.Column("last_confirmed_up", sa.Boolean))
    op.create_table(
        "notification_preferences",
        sa.Column(
            "user_id",
            sa.Integer,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("email", sa.Boolean),
        sa.Column("events", sa.JSON, nullable=False),
        sa.Column("telegram", sa.String),
        sa.Column("webhook", sa.String),
    )
    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("account_id", sa.Integer),
        sa.Column("role", sa.String, nullable=False),
        sa.Column("channel", sa.String, nullable=False),
        sa.Column("kind", sa.String, nullable=False),
        sa.Column("subject", sa.String, nullable=False),
        sa.Column("event_key", sa.String, nullable=False),
        sa.Column("message", sa.String, nullable=False),
        sa.Column("status", sa.String, nullable=False),
        sa.Column("attempts", sa.Integer, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("due_at", sa.DateTime),
        sa.Column("finished_at", sa.DateTime),
        sa.Column("last_error", sa.String),
        sa.UniqueConstraint("user_id", "channel", "kind", "subject", "event_key"),
        sqlite_autoincrement=True,
    )
    op.create_index(
        "ix_notification_delivery_user", "notification_deliveries", ["user_id", "id"]
    )
    op.create_index(
        "ix_notification_delivery_due", "notification_deliveries", ["due_at", "id"]
    )
    op.create_index(
        "ix_notification_delivery_age", "notification_deliveries", ["created_at"]
    )


def downgrade() -> None:
    op.drop_column("monitoring_targets", "last_confirmed_up")
    op.drop_table("notification_deliveries")
    op.drop_table("notification_preferences")
