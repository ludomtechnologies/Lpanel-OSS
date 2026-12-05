"""Store managed WordPress automatic update rules."""

import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "wordpress_update_rules",
        sa.Column(
            "site_id",
            sa.Integer(),
            sa.ForeignKey("sites.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("installation_id", sa.String(), primary_key=True),
        sa.Column("kind", sa.String(), primary_key=True),
        sa.Column("slug", sa.String(), primary_key=True),
        sa.Column("mode", sa.String(), nullable=False),
        sa.Column("next_run_at", sa.DateTime(), nullable=False),
    )
    op.create_index(
        "ix_wordpress_update_rules_next_run_at",
        "wordpress_update_rules",
        ["next_run_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_wordpress_update_rules_next_run_at", table_name="wordpress_update_rules"
    )
    op.drop_table("wordpress_update_rules")
