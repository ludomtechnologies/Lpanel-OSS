"""Add two-factor enrollment, challenge and remembered browser state."""

import sqlalchemy as sa
from alembic import op

revision = "0073"
down_revision = "0072"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_last_step", sa.Integer()))
    op.add_column("users", sa.Column("recovery_code_hashes", sa.JSON()))
    op.add_column("sessions", sa.Column("two_factor_pending", sa.String()))
    op.add_column("sessions", sa.Column("totp_setup_secret", sa.String()))
    op.add_column("sessions", sa.Column("totp_setup_expires_at", sa.DateTime()))
    op.add_column("login_events", sa.Column("two_factor_result", sa.String()))
    op.create_table(
        "remembered_devices",
        sa.Column("token_hash", sa.String(), primary_key=True),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_remembered_devices_user_id", "remembered_devices", ["user_id"])
    op.create_index(
        "ix_remembered_devices_expires_at", "remembered_devices", ["expires_at"]
    )


def downgrade() -> None:
    # Older releases treat all session rows as fully authenticated.
    op.execute("DELETE FROM sessions WHERE two_factor_pending IS NOT NULL")
    op.drop_table("remembered_devices")
    op.drop_column("login_events", "two_factor_result")
    op.drop_column("sessions", "totp_setup_expires_at")
    op.drop_column("sessions", "totp_setup_secret")
    op.drop_column("sessions", "two_factor_pending")
    op.drop_column("users", "recovery_code_hashes")
    op.drop_column("users", "totp_last_step")
