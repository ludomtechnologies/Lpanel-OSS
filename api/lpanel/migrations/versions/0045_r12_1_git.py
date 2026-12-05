"""Store Git repository settings and scoped HTTPS deploy keys."""

import sqlalchemy as sa
from alembic import op

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "git_repositories",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "site_id",
            sa.Integer(),
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("https_enabled", sa.Boolean(), nullable=False),
        sa.Column("deploy_on_push", sa.Boolean(), nullable=False),
        sa.Column("deployed_revision", sa.String(), nullable=True),
        sa.Column("deploy_error", sa.String(), nullable=True),
        sa.UniqueConstraint("site_id", "name"),
        sa.CheckConstraint("status IN ('initializing', 'ready', 'retiring')"),
    )
    op.create_table(
        "git_deploy_keys",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "repository_id",
            sa.String(),
            sa.ForeignKey("git_repositories.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("label", sa.String(), nullable=False),
        sa.Column("secret_hash", sa.String(), nullable=False),
        sa.Column("can_push", sa.Boolean(), nullable=False),
    )
    op.create_index(
        "ix_git_deploy_keys_repository_id", "git_deploy_keys", ["repository_id"]
    )


def downgrade() -> None:
    op.drop_table("git_deploy_keys")
    op.drop_table("git_repositories")
