"""Bind signup details to the email verification token."""

import sqlalchemy as sa
from alembic import op

revision = "0014a"
down_revision = "0013b"


def upgrade() -> None:
    op.add_column("email_tokens", sa.Column("signup_details", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("email_tokens", "signup_details")
