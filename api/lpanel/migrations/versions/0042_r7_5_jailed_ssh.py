"""Store plan SSH permissions and per-account public keys."""

import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "plans",
        sa.Column(
            "ssh_enabled", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.create_table(
        "account_ssh_keys",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "account_id",
            sa.Integer(),
            sa.ForeignKey("accounts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("label", sa.String(), nullable=False),
        sa.Column("public_key", sa.String(), nullable=False),
        sa.Column("fingerprint", sa.String(), nullable=False),
        sa.UniqueConstraint("account_id", "fingerprint"),
    )
    op.create_index(
        "ix_account_ssh_keys_account_id", "account_ssh_keys", ["account_id"]
    )


def downgrade() -> None:
    op.drop_table("account_ssh_keys")
    op.drop_column("plans", "ssh_enabled")
