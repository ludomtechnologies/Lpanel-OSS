"""Store registered servers and one-time node join credentials."""

import sqlalchemy as sa
from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "nodes",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("name", sa.String(), nullable=False, unique=True),
        sa.Column("types", sa.JSON(), nullable=False),
        sa.Column("network", sa.String(), nullable=False),
        sa.Column("address", sa.String(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("version", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime()),
        sa.Column("missed_heartbeats", sa.Integer(), nullable=False),
        sa.Column("cert_fingerprint", sa.String(), nullable=False, unique=True),
        sa.Column("install_secret_hash", sa.String(), nullable=False, unique=True),
        sa.Column("install_expires_at", sa.DateTime(), nullable=False),
        if_not_exists=True,
    )
    op.create_table(
        "node_join_tokens",
        sa.Column("secret_hash", sa.String(), primary_key=True),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        if_not_exists=True,
    )
    op.create_index(
        "ix_node_join_tokens_expires_at",
        "node_join_tokens",
        ["expires_at"],
        if_not_exists=True,
    )


def downgrade() -> None:
    # Older releases ignore these tables. Preserve linked nodes and spent tokens
    # across a rollback and subsequent upgrade.
    pass
