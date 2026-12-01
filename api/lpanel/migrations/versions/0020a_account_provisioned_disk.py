"""Record the disk allowance passed to the agent at account provisioning."""

import sqlalchemy as sa
from alembic import op

revision = "0020a"
down_revision = "0019a"


def upgrade() -> None:
    op.add_column("accounts", sa.Column("provisioned_disk_mb", sa.Integer()))
    # Plan edits can change the advertised allowance without changing the host quota.
    # Backfill from completed provisioning receipts and leave missing values unknown.
    op.execute("""
        WITH receipts AS (
            SELECT target, max(id) AS id
            FROM audit_log WHERE action = 'account.create' GROUP BY target
        )
        UPDATE accounts
        SET provisioned_disk_mb = json_extract(audit_log.details, '$.disk_mb')
        FROM receipts JOIN audit_log ON audit_log.id = receipts.id
        WHERE receipts.target = 'account:' || accounts.id
          AND json_extract(audit_log.details, '$.username') = accounts.username
          AND json_type(audit_log.details, '$.disk_mb') = 'integer'
          AND json_extract(audit_log.details, '$.disk_mb') BETWEEN 1 AND 4294967295
    """)


def downgrade() -> None:
    op.drop_column("accounts", "provisioned_disk_mb")
