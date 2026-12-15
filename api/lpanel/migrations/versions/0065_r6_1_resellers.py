"""Add delegated users and private reseller plans."""

import sqlalchemy as sa
from alembic import op

revision = "0065"
down_revision = "0064"


def _require_batch_connection() -> None:
    if op.get_bind().exec_driver_sql("PRAGMA foreign_keys").scalar():
        raise RuntimeError("Use the LUDOM PANEL migration connection to rebuild users.")


def upgrade() -> None:
    _require_batch_connection()
    op.create_table(
        "resellers",
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), primary_key=True),
        sa.Column("can_manage_clients", sa.Boolean(), nullable=False),
        sa.Column("can_manage_plans", sa.Boolean(), nullable=False),
        sa.Column("max_clients", sa.Integer(), nullable=False),
        sa.Column("max_plans", sa.Integer(), nullable=False),
        sa.Column("disk_mb", sa.Integer(), nullable=False),
        sa.Column("bandwidth_gb", sa.Integer(), nullable=False),
        sa.Column("max_sites", sa.Integer(), nullable=False),
        sa.Column("max_databases", sa.Integer(), nullable=False),
    )
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("user_role", type_="check")
        batch.alter_column("role", type_=sa.String(8))
        batch.add_column(sa.Column("reseller_id", sa.Integer(), nullable=True))
        batch.add_column(
            sa.Column(
                "reseller_disabled", sa.Boolean(), nullable=False, server_default="0"
            )
        )
        batch.create_foreign_key(
            "fk_users_reseller", "resellers", ["reseller_id"], ["user_id"]
        )
        batch.create_check_constraint(
            "user_role", "role IN ('admin', 'client', 'reseller')"
        )
        batch.create_check_constraint(
            "reseller_email", "role != 'reseller' OR email IS NOT NULL"
        )
        batch.create_check_constraint(
            "reseller_client", "reseller_id IS NULL OR role = 'client'"
        )
        batch.create_check_constraint(
            "reseller_client_disable",
            "reseller_disabled = 0 OR (reseller_id IS NOT NULL AND status = 'disabled')",
        )
        batch.create_index("ix_users_reseller_id", ["reseller_id"])

    # Keep the plan table and its identifier sequence intact. Existing plans
    # receive NULL ownership and retain their public/private status.
    op.execute(
        "ALTER TABLE plans ADD COLUMN reseller_id INTEGER REFERENCES resellers(user_id) "
        "CONSTRAINT private_reseller_plan CHECK (reseller_id IS NULL OR is_public = 0)"
    )
    op.create_index("ix_plans_reseller_id", "plans", ["reseller_id"])


def downgrade() -> None:
    _require_batch_connection()
    if op.get_bind().exec_driver_sql("SELECT 1 FROM resellers LIMIT 1").first():
        raise RuntimeError("Restore a pre-reseller backup to downgrade this database.")
    op.drop_index("ix_plans_reseller_id", table_name="plans")
    op.execute("ALTER TABLE plans DROP COLUMN reseller_id")
    with op.batch_alter_table("users") as batch:
        batch.drop_index("ix_users_reseller_id")
        batch.drop_constraint("fk_users_reseller", type_="foreignkey")
        batch.drop_constraint("reseller_email", type_="check")
        batch.drop_constraint("reseller_client", type_="check")
        batch.drop_constraint("reseller_client_disable", type_="check")
        batch.drop_constraint("user_role", type_="check")
        batch.alter_column("role", type_=sa.String(6))
        batch.drop_column("reseller_id")
        batch.drop_column("reseller_disabled")
        batch.create_check_constraint("user_role", "role IN ('admin', 'client')")
    op.drop_table("resellers")
