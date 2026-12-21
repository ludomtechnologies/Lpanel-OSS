"""Store the desired FastCGI page cache settings per site."""

import sqlalchemy as sa
from alembic import op

revision = "0077"
down_revision = "0076"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for name in ("enabled", "wordpress", "pending"):
        op.add_column(
            "sites",
            sa.Column(
                f"page_cache_{name}", sa.Boolean(), server_default="0", nullable=False
            ),
        )
    op.add_column("sites", sa.Column("page_cache_error", sa.String()))
    op.add_column("sites", sa.Column("page_cache_token_id", sa.String()))


def downgrade() -> None:
    for name in ("token_id", "error", "pending", "wordpress", "enabled"):
        op.drop_column("sites", f"page_cache_{name}")
