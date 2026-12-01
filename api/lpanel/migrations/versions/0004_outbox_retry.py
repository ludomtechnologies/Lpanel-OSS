"""Persist outbox retry deadlines."""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"


def upgrade() -> None:
    # Existing queued emails have no deadline and are immediately eligible.
    op.add_column("outbox_emails", sa.Column("next_attempt_at", sa.DateTime()))


def downgrade() -> None:
    op.drop_column("outbox_emails", "next_attempt_at")
