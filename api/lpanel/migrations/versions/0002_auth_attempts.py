"""Persist authentication rate limits."""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"


def upgrade() -> None:
    op.create_table(
        "auth_attempts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scope", sa.String(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("attempted_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_auth_attempts_bucket", "auth_attempts", ["scope", "subject"])
    op.create_index("ix_auth_attempts_attempted_at", "auth_attempts", ["attempted_at"])


def downgrade() -> None:
    op.drop_index("ix_auth_attempts_attempted_at", table_name="auth_attempts")
    op.drop_index("ix_auth_attempts_bucket", table_name="auth_attempts")
    op.drop_table("auth_attempts")
