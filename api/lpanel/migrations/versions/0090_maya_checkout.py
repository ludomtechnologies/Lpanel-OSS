"""Add Maya credentials and identify Maya attempts in the shared checkout table."""

import sqlalchemy as sa
from alembic import op

revision = "0090"
down_revision = "0089"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "maya_settings",
        sa.Column("test_mode", sa.Boolean(), primary_key=True),
        sa.Column("selected", sa.Boolean(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("public_key", sa.String()),
        sa.Column("secret_key_ciphertext", sa.String()),
        sa.Column("secret_key_last4", sa.String()),
    )
    op.create_index(
        "uq_maya_selected",
        "maya_settings",
        ["selected"],
        unique=True,
        sqlite_where=sa.text("selected = 1"),
    )
    op.add_column(
        "checkout_attempts",
        sa.Column("provider", sa.String(), nullable=False, server_default="stripe"),
    )
    op.add_column("checkout_attempts", sa.Column("checkout_url", sa.String()))


def downgrade() -> None:
    op.execute("DELETE FROM checkout_attempts WHERE provider = 'maya'")
    op.drop_column("checkout_attempts", "checkout_url")
    op.drop_column("checkout_attempts", "provider")
    op.drop_table("maya_settings")
