"""Persist expiring list invitations and bounded moderation queues."""

import sqlalchemy as sa
from alembic import op

revision = "0044"
down_revision = "0043"


def ownership_column() -> sa.Column[int]:
    return sa.Column(
        "generation",
        sa.Integer(),
        sa.ForeignKey("mail_tracking_ownership.generation", ondelete="CASCADE"),
        primary_key=True,
    )


def upgrade() -> None:
    op.create_table(
        "mail_list_members",
        ownership_column(),
        sa.Column("list_id", sa.String(), primary_key=True),
        sa.Column("address", sa.String(), primary_key=True),
        sa.Column("token_digest", sa.String(), unique=True),
        sa.Column("expires_at", sa.Integer()),
    )
    op.create_table(
        "mail_list_posts",
        ownership_column(),
        sa.Column("list_id", sa.String(), primary_key=True),
        sa.Column("queue_id", sa.String(), primary_key=True),
        sa.Column("received_at", sa.Integer(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.Column("message", sa.LargeBinary()),
    )
    op.create_index(
        "ix_mail_list_posts_received_at", "mail_list_posts", ["received_at"]
    )


def downgrade() -> None:
    op.drop_table("mail_list_posts")
    op.drop_table("mail_list_members")
