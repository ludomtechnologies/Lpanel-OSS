"""Persist the next weekly phpMyAdmin check."""

import random
from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"


def upgrade() -> None:
    op.add_column("phpmyadmin_update", sa.Column("next_check_at", sa.DateTime()))
    state = sa.table(
        "phpmyadmin_update",
        sa.column("checked_at", sa.DateTime()),
        sa.column("next_check_at", sa.DateTime()),
    )
    first = datetime.now(UTC).replace(tzinfo=None) + timedelta(
        seconds=random.uniform(60, timedelta(weeks=1).total_seconds())
    )
    op.execute(
        state.update().values(
            next_check_at=sa.func.coalesce(
                sa.func.datetime(state.c.checked_at, "+7 days"), first
            )
        )
    )


def downgrade() -> None:
    op.drop_column("phpmyadmin_update", "next_check_at")
