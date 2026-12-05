"""Store parked domains and the per-account domain attachment limit."""

import sqlalchemy as sa
from alembic import op

revision = "0047"
down_revision = "0046"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "sites", sa.Column("pointers", sa.JSON(), server_default="[]", nullable=False)
    )
    op.add_column(
        "plans",
        sa.Column(
            "max_domain_attachments", sa.Integer(), server_default="10", nullable=False
        ),
    )


def downgrade() -> None:
    # An older agent interprets the pointer server names as ordinary aliases.
    # Require their removal through the panel before downgrading.
    if op.get_bind().scalar(
        sa.text("""
        SELECT 1 FROM sites
        WHERE json_array_length(pointers) > 0
           OR json_array_length(pending_operation, '$.pointers') > 0
        LIMIT 1
    """)
    ):
        raise RuntimeError(
            "Remove or reconcile all domain pointers before downgrading."
        )
    op.drop_column("plans", "max_domain_attachments")
    op.drop_column("sites", "pointers")
