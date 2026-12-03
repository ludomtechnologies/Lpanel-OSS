"""Add optional settings for the public storefront."""

import sqlalchemy as sa
from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    settings = sa.table(
        "settings", sa.column("key", sa.String), sa.column("value", sa.JSON)
    )
    op.execute(
        settings.insert()
        .prefix_with("OR IGNORE")
        .values(
            [
                {"key": key, "value": sa.text("'null'")}
                for key in (
                    "promo_text",
                    "hero_headline",
                    "hero_subheadline",
                    "featured_plan_slug",
                    "features",
                    "faq",
                    "contact_email",
                    "terms_url",
                    "privacy_url",
                )
            ]
        )
    )


def downgrade() -> None:
    # Earlier releases ignore these JSON settings. Keep the storefront copy for re-upgrade.
    pass
