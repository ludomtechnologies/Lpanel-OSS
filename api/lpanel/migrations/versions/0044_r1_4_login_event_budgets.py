"""Apply one login retention policy to panel and host events."""

import sqlalchemy as sa
from alembic import op

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("login_events", sa.Column("throttle_scope", sa.String()))
    op.add_column("login_events", sa.Column("aggregate_day", sa.Date()))
    op.add_column("login_events", sa.Column("aggregate_key", sa.String()))
    op.add_column("login_events", sa.Column("first_seen_at", sa.DateTime()))
    op.add_column(
        "login_events",
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="1"),
    )
    op.drop_index("ix_login_events_group_time", table_name="login_events")
    op.create_index(
        "ix_login_events_retention",
        "login_events",
        ["user_id", "success", "occurred_at", "id"],
        sqlite_where=sa.text("aggregate_day IS NULL"),
    )
    op.create_index(
        "ix_login_events_aggregate",
        "login_events",
        ["aggregate_day", "source", "aggregate_key"],
        unique=True,
        sqlite_where=sa.text("aggregate_day IS NOT NULL"),
    )


def downgrade() -> None:
    op.execute("DELETE FROM login_events WHERE aggregate_day IS NOT NULL")
    op.drop_index("ix_login_events_aggregate", table_name="login_events")
    op.drop_index("ix_login_events_retention", table_name="login_events")
    op.create_index(
        "ix_login_events_group_time", "login_events", ["external", "occurred_at", "id"]
    )
    for column in (
        "attempt_count",
        "first_seen_at",
        "aggregate_key",
        "aggregate_day",
        "throttle_scope",
    ):
        op.drop_column("login_events", column)
