"""Track DNSSEC intent, dispatch state, withdrawal deadlines and rollover schedules."""

import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dns_zones",
        sa.Column(
            "dnssec_enabled", sa.Boolean(), server_default=sa.false(), nullable=False
        ),
    )
    op.add_column(
        "dns_zones",
        sa.Column(
            "dnssec_may_be_signed",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
    )
    op.add_column("dns_zones", sa.Column("dnssec_disable_at", sa.Integer()))
    op.add_column("dns_zones", sa.Column("dnssec_next_at", sa.Integer()))


def downgrade() -> None:
    op.drop_column("dns_zones", "dnssec_next_at")
    op.drop_column("dns_zones", "dnssec_disable_at")
    op.drop_column("dns_zones", "dnssec_may_be_signed")
    op.drop_column("dns_zones", "dnssec_enabled")
