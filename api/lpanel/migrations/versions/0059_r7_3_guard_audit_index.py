"""Index Guard quarantine receipt deduplication in the audit log."""

from alembic import op

revision = "0059"
down_revision = "0058"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_audit_log_action_target", "audit_log", ["action", "target"])


def downgrade() -> None:
    op.drop_index("ix_audit_log_action_target", table_name="audit_log")
