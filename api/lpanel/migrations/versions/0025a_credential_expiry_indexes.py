"""Index expiry timestamps for bounded credential cleanup."""

from alembic import op

revision = "0025a"
down_revision = "0024"


def upgrade() -> None:
    op.create_index("ix_sessions_expires_at", "sessions", ["expires_at"])
    op.create_index("ix_email_tokens_expires_at", "email_tokens", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_email_tokens_expires_at", table_name="email_tokens")
    op.drop_index("ix_sessions_expires_at", table_name="sessions")
