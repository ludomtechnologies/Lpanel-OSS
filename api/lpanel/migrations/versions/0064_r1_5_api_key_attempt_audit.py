"""Bound API key write attempts while preserving operation audit records."""

import sqlalchemy as sa
from alembic import op

revision = "0064"
down_revision = "0063"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DELETE FROM audit_log
        WHERE id IN (
            SELECT id FROM (
                SELECT id, ROW_NUMBER() OVER (
                    PARTITION BY user_id ORDER BY id DESC
                ) AS attempt_rank
                FROM audit_log WHERE action = 'api_key.use'
            ) WHERE attempt_rank > 1000
        )
        """
    )
    op.execute(
        "UPDATE audit_log SET action = 'api_key.attempt' WHERE action = 'api_key.use'"
    )
    op.create_index(
        "ix_audit_log_api_key_attempts",
        "audit_log",
        ["user_id", "id"],
        sqlite_where=sa.text("action = 'api_key.attempt'"),
    )


def downgrade() -> None:
    op.drop_index("ix_audit_log_api_key_attempts", table_name="audit_log")
    op.execute(
        "UPDATE audit_log SET action = 'api_key.use' WHERE action = 'api_key.attempt'"
    )
