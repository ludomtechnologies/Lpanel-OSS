"""Add plan PHP policies and account CLI preferences."""

import sqlalchemy as sa
from alembic import op

revision = "0072"
down_revision = "0071"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("plans", sa.Column("php_allowed_versions", sa.JSON()))
    op.add_column("plans", sa.Column("php_default_version", sa.String(7)))
    op.add_column("resellers", sa.Column("php_allowed_versions", sa.JSON()))
    op.add_column("accounts", sa.Column("php_cli_version", sa.String(7)))


def downgrade() -> None:
    op.drop_column("accounts", "php_cli_version")
    op.drop_column("resellers", "php_allowed_versions")
    op.drop_column("plans", "php_default_version")
    op.drop_column("plans", "php_allowed_versions")
