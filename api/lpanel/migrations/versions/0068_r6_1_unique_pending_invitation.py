"""Keep only the latest pending invitation per normalized address."""

from alembic import op

revision = "0068"
down_revision = "0067"


def upgrade() -> None:
    op.execute(
        "DELETE FROM account_invitations WHERE id NOT IN ("
        "SELECT max(id) FROM account_invitations GROUP BY lower(trim(email)))"
    )
    op.execute("UPDATE account_invitations SET email = lower(trim(email))")
    op.create_index(
        "ix_account_invitations_email", "account_invitations", ["email"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_account_invitations_email", table_name="account_invitations")
