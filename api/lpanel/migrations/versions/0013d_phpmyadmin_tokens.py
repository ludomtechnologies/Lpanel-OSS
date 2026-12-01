"""Store single-use phpMyAdmin grants."""

import sqlalchemy as sa
from alembic import op

revision = "0013d"
down_revision = "0012"


def upgrade() -> None:
    op.create_table(
        "phpmyadmin_tokens",
        sa.Column("token_hash", sa.String(), primary_key=True),
        sa.Column(
            "session_id",
            sa.Integer(),
            sa.ForeignKey("sessions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "database_id",
            sa.Integer(),
            sa.ForeignKey("databases.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
    )
    for column in ("session_id", "database_id", "expires_at"):
        op.create_index(f"ix_phpmyadmin_tokens_{column}", "phpmyadmin_tokens", [column])


def downgrade() -> None:
    op.drop_table("phpmyadmin_tokens")
