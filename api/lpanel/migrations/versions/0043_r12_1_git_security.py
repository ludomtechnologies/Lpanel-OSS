"""Persist Git deployment attempts and explicit deploy-key grants."""

import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "git_deploy_keys",
        sa.Column("can_deploy", sa.Boolean(), nullable=False, server_default="0"),
    )
    op.add_column("git_repositories", sa.Column("pending_deployment", sa.String()))


def downgrade() -> None:
    op.drop_column("git_repositories", "pending_deployment")
    op.drop_column("git_deploy_keys", "can_deploy")
