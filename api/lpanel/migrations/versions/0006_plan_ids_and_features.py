"""Reserve plan IDs and repair previously stored invalid feature text."""

import re

import sqlalchemy as sa
from alembic import op
from sqlalchemy.engine import Connection

revision = "0006"
down_revision = "0005"


def _rebuild_plans(connection: Connection, *, autoincrement: bool) -> None:
    # Orders and accounts still reference plans while Alembic replaces the table.
    connection.exec_driver_sql("PRAGMA defer_foreign_keys = ON")
    with op.batch_alter_table(
        "plans", recreate="always", table_kwargs={"sqlite_autoincrement": autoincrement}
    ):
        pass
    if connection.exec_driver_sql("PRAGMA foreign_key_check").first() is not None:
        raise RuntimeError("Plan migration failed foreign key validation.")
    # SQLite can retain deferred violations from dropping the old table even
    # after the replacement restores all references. Clear them after checking.
    connection.exec_driver_sql("PRAGMA defer_foreign_keys = OFF")


def _repair_feature_text(connection: Connection) -> None:
    plans = sa.table(
        "plans", sa.column("id", sa.Integer), sa.column("features", sa.JSON)
    )
    for plan_id, features in connection.execute(
        sa.select(plans.c.id, plans.c.features)
    ).all():
        if features is not None and (
            not isinstance(features, list)
            or not all(isinstance(text, str) for text in features)
        ):
            raise RuntimeError(
                f"Plan {plan_id} has invalid features. Expected a list of strings."
            )
        repaired = [
            re.sub(r"[\ud800-\udfff]", "\ufffd", text) for text in (features or [])
        ]
        if repaired != features:
            connection.execute(
                plans.update().where(plans.c.id == plan_id).values(features=repaired)
            )


def upgrade() -> None:
    connection = op.get_bind()
    _rebuild_plans(connection, autoincrement=True)
    # The old table did not retain IDs after deletion. Reserve audited IDs too.
    op.execute("DELETE FROM sqlite_sequence WHERE name = 'plans'")
    op.execute(
        """
        INSERT INTO sqlite_sequence (name, seq)
        SELECT 'plans', MAX(0, COALESCE(MAX(plan_id), 0))
        FROM (
            SELECT id AS plan_id FROM plans
            UNION ALL
            SELECT CAST(substr(target, 6) AS INTEGER) AS plan_id
            FROM audit_log
            WHERE action IN ('plan.create', 'plan.update', 'plan.delete')
                AND target LIKE 'plan:%'
        )
        """
    )
    _repair_feature_text(connection)


def downgrade() -> None:
    _rebuild_plans(op.get_bind(), autoincrement=False)
