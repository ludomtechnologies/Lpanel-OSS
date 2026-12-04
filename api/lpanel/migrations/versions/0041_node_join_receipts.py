"""Keep a short-lived receipt for an interrupted node enrollment."""

import sqlalchemy as sa
from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "node_join_receipts",
        sa.Column("secret_hash", sa.String(), primary_key=True),
        sa.Column(
            "node_id",
            sa.String(),
            sa.ForeignKey("nodes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("request_hash", sa.String(), nullable=False),
        sa.Column("cert_pem", sa.String(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        if_not_exists=True,
    )
    op.create_index(
        "ix_node_join_receipts_expires_at",
        "node_join_receipts",
        ["expires_at"],
        if_not_exists=True,
    )


def downgrade() -> None:
    # The previous release ignores receipts. Retain them across a release switch.
    pass
