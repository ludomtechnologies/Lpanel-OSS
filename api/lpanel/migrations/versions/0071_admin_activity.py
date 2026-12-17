"""Store login user agents and index history and client SSL job lookups."""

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
    op.create_index("ix_jobs_account_kind", "jobs", ["account_id", "kind"])
    op.drop_index("ix_jobs_account_id", table_name="jobs")
    op.create_index(
        "ix_jobs_ssl_pending",
        "jobs",
        ["kind", "status"],
        sqlite_where=sa.text("kind = 'ssl.issue' AND status IN ('queued', 'running')"),
    )
    # Typed columns let SQLite seek on the correlated site ID and domain.
    # Invalid JSON in legacy job rows must not prevent the upgrade.
    op.add_column(
        "jobs",
        sa.Column(
            "ssl_site_id",
            sa.Integer(),
            sa.Computed(
                "CASE WHEN kind = 'ssl.issue' AND json_valid(params) "
                "THEN json_extract(params, '$.site_id') END",
                persisted=False,
            ),
        ),
    )
    op.add_column(
        "jobs",
        sa.Column(
            "ssl_domain",
            sa.String(),
            sa.Computed(
                "CASE WHEN kind = 'ssl.issue' AND json_valid(params) "
                "THEN json_extract(params, '$.domain') END",
                persisted=False,
            ),
        ),
    )
    op.create_index(
        "ix_jobs_ssl_site_latest",
        "jobs",
        [
            "account_id",
            "ssl_site_id",
            "ssl_domain",
            sa.text("(status IN ('queued', 'running')) DESC"),
            sa.text("id DESC"),
        ],
        sqlite_where=sa.text("account_id IS NOT NULL AND ssl_site_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_jobs_ssl_site_latest", table_name="jobs")
    op.drop_column("jobs", "ssl_domain")
    op.drop_column("jobs", "ssl_site_id")
    op.drop_index("ix_jobs_ssl_pending", table_name="jobs")
    op.create_index("ix_jobs_account_id", "jobs", ["account_id"])
    op.drop_index("ix_jobs_account_kind", table_name="jobs")
    op.drop_index("ix_jobs_kind_status", table_name="jobs")
    op.drop_index("ix_jobs_kind_finished_at", table_name="jobs")
    op.drop_index("ix_audit_log_created_at", table_name="audit_log")
    op.drop_column("login_events", "user_agent")
