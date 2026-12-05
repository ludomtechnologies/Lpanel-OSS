"""Keep bounded panel and system login history."""

import sqlalchemy as sa
from alembic import op

revision = "0048"
down_revision = "0047"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "login_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL")
        ),
        sa.Column("principal", sa.String()),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("external", sa.Boolean(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
        sa.Column("ip", sa.String()),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.Column("two_factor_used", sa.Boolean()),
        sa.Column("journal_cursor", sa.String(), unique=True),
        sa.Column("throttle_bucket", sa.String()),
        sqlite_autoincrement=True,
    )
    op.create_index("ix_login_events_time", "login_events", ["occurred_at", "id"])
    op.create_index(
        "ix_login_events_user_time", "login_events", ["user_id", "occurred_at", "id"]
    )
    op.create_index(
        "ix_login_events_group_time", "login_events", ["external", "occurred_at", "id"]
    )
    op.create_index(
        "ix_login_events_throttle_time",
        "login_events",
        ["throttle_bucket", "occurred_at"],
        sqlite_where=sa.text("throttle_bucket IS NOT NULL"),
    )
    op.create_table(
        "login_journal_checkpoint",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("cursor", sa.String(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    # Historical successes already have a trusted user association. Historical
    # attempt audit rows do not identify the user or record the outcome.
    op.execute(
        """
        INSERT INTO login_events
            (user_id, principal, source, external, occurred_at, ip, success, two_factor_used)
        SELECT user_id, principal, 'panel', 0, occurred_at, ip, 1, 0
        FROM (
            SELECT a.user_id, coalesce(u.email, u.username) AS principal,
                   strftime('%Y-%m-%d %H:%M:%f', a.created_at) || '000' AS occurred_at,
                   a.ip, row_number() OVER (
                       PARTITION BY a.user_id ORDER BY a.created_at DESC, a.id DESC
                   ) AS event_rank
            FROM audit_log AS a LEFT JOIN users AS u ON u.id = a.user_id
            WHERE a.action = 'auth.login' AND a.created_at >= datetime('now', '-30 days')
        )
        WHERE event_rank <= 10000
        """
    )


def downgrade() -> None:
    op.drop_table("login_journal_checkpoint")
    op.drop_table("login_events")
