"""Defer invited account creation until the mailbox owner accepts."""

import sqlalchemy as sa
from alembic import op

revision = "0066"
down_revision = "0065"


def upgrade() -> None:
    op.add_column(
        "resellers",
        sa.Column("revision", sa.Integer(), server_default="1", nullable=False),
    )
    op.create_table(
        "account_invitations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "invited_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("email", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("reseller_privileges", sa.JSON()),
        sa.Column("token_hash", sa.String(), unique=True, nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sqlite_autoincrement=True,
    )
    op.create_index(
        "ix_account_invitations_invited_by", "account_invitations", ["invited_by"]
    )
    op.create_index(
        "ix_account_invitations_expires_at", "account_invitations", ["expires_at"]
    )

    # Old invites were bound to placeholder users. Invalidate the links and
    # release those addresses, including invites whose email tokens expired.
    op.execute(
        "CREATE TEMP TABLE r6_1_unaccepted_users AS SELECT id FROM users "
        "WHERE email_verified_at IS NULL AND password_hash = '' "
        "AND (role = 'reseller' OR reseller_id IS NOT NULL)"
    )
    # The migration connection disables foreign-key actions during schema changes.
    for table in ("sessions", "email_tokens", "api_keys", "resellers"):
        op.execute(
            f"DELETE FROM {table} WHERE user_id IN (SELECT id FROM r6_1_unaccepted_users)"
        )
    op.execute(
        "UPDATE audit_log SET user_id = NULL WHERE user_id IN (SELECT id FROM r6_1_unaccepted_users)"
    )
    op.execute("DELETE FROM users WHERE id IN (SELECT id FROM r6_1_unaccepted_users)")
    op.execute("DROP TABLE r6_1_unaccepted_users")
    op.execute(
        "UPDATE outbox_emails SET status = 'failed', next_attempt_at = NULL, "
        "last_error = 'Invitation was invalidated by an upgrade.' "
        "WHERE status IN ('queued', 'sending') AND template = 'verify_email' "
        "AND json_extract(context, '$.invitation') = 1"
    )


def downgrade() -> None:
    op.drop_table("account_invitations")
    op.drop_column("resellers", "revision")
