"""Scope client-visible jobs to hosting accounts."""

from alembic import op

revision = "0003"
down_revision = "0002"


def upgrade() -> None:
    # SQLite can add a nullable reference without rebuilding the jobs table.
    op.execute(
        "ALTER TABLE jobs ADD COLUMN account_id INTEGER "
        "REFERENCES accounts (id) ON DELETE SET NULL"
    )
    op.create_index("ix_jobs_account_id", "jobs", ["account_id"])


def downgrade() -> None:
    op.drop_index("ix_jobs_account_id", table_name="jobs")
    op.drop_column("jobs", "account_id")
