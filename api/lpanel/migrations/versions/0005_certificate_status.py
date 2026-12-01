"""Record issuance failures before a certificate is installed."""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade() -> None:
    with op.batch_alter_table("certificates") as batch:
        batch.alter_column("expires_at", existing_type=sa.DateTime(), nullable=True)


def downgrade() -> None:
    op.execute("DELETE FROM certificates WHERE expires_at IS NULL")
    with op.batch_alter_table("certificates") as batch:
        batch.alter_column("expires_at", existing_type=sa.DateTime(), nullable=False)
