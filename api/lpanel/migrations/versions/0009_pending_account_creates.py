"""Reserve account ownership before provisioning."""

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"


def upgrade() -> None:
    op.create_table(
        "pending_account_creates",
        sa.Column("username", sa.String(), primary_key=True),
        sa.Column("account_id", sa.Integer(), nullable=False, unique=True),
        sa.Column(
            "owner_user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False
        ),
        sa.Column("plan_id", sa.Integer(), sa.ForeignKey("plans.id"), nullable=False),
        sa.Column("disk_mb", sa.Integer(), nullable=False),
    )
    # Older releases recorded the owner's intent but not the quota. Use the
    # plan's current quota, which the agent checks against any existing account.
    # Keep the earliest unresolved intent because its dispatch may have succeeded.
    op.execute("""
        WITH completed AS (
            SELECT json_extract(details, '$.username') AS username, max(id) AS last_id
            FROM audit_log WHERE action = 'account.create' GROUP BY username
        ), attempts AS (
            SELECT
                json_extract(details, '$.username') AS username,
                cast(substr(target, 9) AS integer) AS account_id,
                json_extract(details, '$.owner_user_id') AS owner_user_id,
                json_extract(details, '$.plan_id') AS plan_id,
                json_extract(details, '$.disk_mb') AS disk_mb,
                id
            FROM audit_log WHERE action = 'account.create_requested'
        ), pending AS (
            SELECT attempts.*, row_number() OVER (
                PARTITION BY attempts.username ORDER BY attempts.id
            ) AS sequence
            FROM attempts
            LEFT JOIN completed USING (username)
            LEFT JOIN accounts ON accounts.username = attempts.username
            WHERE attempts.id > coalesce(completed.last_id, 0) AND accounts.id IS NULL
        )
        INSERT INTO pending_account_creates
            (username, account_id, owner_user_id, plan_id, disk_mb)
        SELECT pending.username, pending.account_id, pending.owner_user_id,
               pending.plan_id, coalesce(pending.disk_mb, plans.disk_mb)
        FROM pending JOIN plans ON plans.id = pending.plan_id
        WHERE pending.sequence = 1
    """)


def downgrade() -> None:
    op.drop_table("pending_account_creates")
