"""Persist virtual mailbox and forwarding configuration per hosted site."""

import sqlalchemy as sa
from alembic import op

revision = "r4_1_mail"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "mail_domain_authorizations",
        sa.Column(
            "site_id",
            sa.Integer(),
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        if_not_exists=True,
    )
    op.create_table(
        "mail_settings",
        sa.Column(
            "site_id",
            sa.Integer(),
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("applied_revision", sa.Integer(), nullable=False),
        sa.Column("applied_config", sa.JSON(), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("job_id", sa.Integer(), nullable=False),
        if_not_exists=True,
    )


def downgrade() -> None:
    # An older panel ignores these records. Preserve mailbox identity and
    # desired state for a later re-upgrade.
    pass
