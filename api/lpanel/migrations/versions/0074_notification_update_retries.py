"""Allow failed update alerts to be retried while retaining delivery history."""

import sqlalchemy as sa
from alembic import op

revision = "0074"
down_revision = "0073"

TABLE = "notification_deliveries"
COLUMNS = ["user_id", "channel", "kind", "subject", "event_key"]
INDEX = "ix_notification_delivery_event"
SUBJECT_INDEX = "ix_notification_delivery_subject"
CONSTRAINT = "uq_notification_deliveries_user_id"
NAMING_CONVENTION = {"uq": "uq_%(table_name)s_%(column_0_name)s"}


def _rebuild(*, upgrade: bool) -> None:
    connection = op.get_bind()
    sequence = connection.scalar(
        sa.text("SELECT seq FROM sqlite_sequence WHERE name = :table"), {"table": TABLE}
    )
    with op.batch_alter_table(
        TABLE,
        naming_convention=NAMING_CONVENTION,
        recreate="always",
        table_kwargs={"sqlite_autoincrement": True},
    ) as batch:
        if upgrade:
            batch.drop_constraint(CONSTRAINT, type_="unique")
        else:
            batch.drop_index(INDEX)
            batch.drop_index(SUBJECT_INDEX)
            batch.create_unique_constraint(CONSTRAINT, COLUMNS)
    if sequence is not None:
        # Delivery IDs also identify webhook requests outside the database.
        connection.execute(
            sa.text("DELETE FROM sqlite_sequence WHERE name = :table"), {"table": TABLE}
        )
        connection.execute(
            sa.text(
                "INSERT INTO sqlite_sequence (name, seq) VALUES (:table, :sequence)"
            ),
            {"table": TABLE, "sequence": sequence},
        )


def upgrade() -> None:
    _rebuild(upgrade=True)
    op.create_index(
        INDEX,
        TABLE,
        COLUMNS,
        unique=True,
        sqlite_where=sa.text(
            "kind != 'update_available' OR status NOT IN ('failed', 'cancelled')"
        ),
    )
    op.create_index(SUBJECT_INDEX, TABLE, COLUMNS[:-1])


def downgrade() -> None:
    # Preserve a successful or active delivery in preference to a failed retry.
    op.execute("""
        DELETE FROM notification_deliveries WHERE id IN (
            SELECT id FROM (
                SELECT id, row_number() OVER (
                    PARTITION BY user_id, channel, kind, subject, event_key
                    ORDER BY (status = 'sent') DESC, (finished_at IS NULL) DESC, id DESC
                ) AS position
                FROM notification_deliveries
                WHERE kind = 'update_available'
            ) WHERE position > 1
        )
        """)
    _rebuild(upgrade=False)
