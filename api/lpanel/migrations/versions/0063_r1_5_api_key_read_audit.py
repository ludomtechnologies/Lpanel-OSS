"""Bound API key read history while retaining mutation audit entries."""

import sqlalchemy as sa
from alembic import op

revision = "0063"
down_revision = "0062"
branch_labels = None
depends_on = None

LEGACY_READS = """action = 'api_key.use'
    AND json_extract(details, '$.method') IN ('GET', 'HEAD', 'OPTIONS')"""


def upgrade() -> None:
    # Keep the 1,000 newest reads for each actor. Preserve records with no actor ID.
    op.execute(
        f"""
        DELETE FROM audit_log
        WHERE id IN (
            SELECT id FROM (
                SELECT id, ROW_NUMBER() OVER (
                    PARTITION BY user_id ORDER BY id DESC
                ) AS read_rank
                FROM audit_log WHERE user_id IS NOT NULL AND {LEGACY_READS}
            ) WHERE read_rank > 1000
        )
        """
    )
    op.execute(f"UPDATE audit_log SET action = 'api_key.read' WHERE {LEGACY_READS}")
    op.create_index(
        "ix_audit_log_api_key_reads",
        "audit_log",
        ["user_id", "id"],
        sqlite_where=sa.text("action = 'api_key.read'"),
    )


def downgrade() -> None:
    op.drop_index("ix_audit_log_api_key_reads", table_name="audit_log")
    op.execute(
        "UPDATE audit_log SET action = 'api_key.use' WHERE action = 'api_key.read'"
    )
