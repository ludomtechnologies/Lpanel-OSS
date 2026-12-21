"""Persist rolling SMTP submission recipient counts."""

import sqlalchemy as sa
from alembic import op

revision = "0073"
down_revision = "0072"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mail_submission_usage",
        sa.Column("scope", sa.String(), primary_key=True),
        sa.Column("identity", sa.String(), primary_key=True),
        sa.Column("second", sa.Integer(), primary_key=True),
        sa.Column("recipients", sa.Integer(), nullable=False),
    )
    op.create_index(
        "ix_mail_submission_usage_second", "mail_submission_usage", ["second"]
    )

    op.create_table(
        "mail_submission_reservations",
        sa.Column("queue_id", sa.String(), primary_key=True),
        sa.Column("login", sa.String(), nullable=False),
        sa.Column("account", sa.String(), nullable=False),
        sa.Column("second", sa.Integer(), nullable=False),
        sa.Column("recipients", sa.Integer(), nullable=False),
        sa.Column("confirmed", sa.Boolean(), nullable=False),
    )
    op.create_index(
        "ix_mail_submission_reservations_login",
        "mail_submission_reservations",
        ["login"],
    )
    op.create_index(
        "ix_mail_submission_reservations_account",
        "mail_submission_reservations",
        ["account"],
    )


def downgrade() -> None:
    op.drop_table("mail_submission_reservations")
    op.drop_table("mail_submission_usage")
