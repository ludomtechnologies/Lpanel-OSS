"""Store user agents for panel login events and index admin history reads."""

import sqlalchemy as sa
from alembic import op

revision = "0071"
down_revision = "0070"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("login_events", sa.Column("user_agent", sa.String(512)))
    op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"])
    op.create_index("ix_jobs_kind_finished_at", "jobs", ["kind", "finished_at"])
    op.create_index("ix_jobs_kind_status", "jobs", ["kind", "status"])


def downgrade() -> None:
    op.drop_index("ix_jobs_kind_status", table_name="jobs")
    op.drop_index("ix_jobs_kind_finished_at", table_name="jobs")
    op.drop_index("ix_audit_log_created_at", table_name="audit_log")
    op.drop_column("login_events", "user_agent")
