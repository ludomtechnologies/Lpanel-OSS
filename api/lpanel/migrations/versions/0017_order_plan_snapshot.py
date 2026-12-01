"""Preserve order terms when the associated plan is deleted."""

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"

FK_NAME = "fk_orders_plan_id_plans"
NAMING_CONVENTION = {
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"
}


def upgrade() -> None:
    op.add_column("orders", sa.Column("plan_snapshot", sa.JSON(), nullable=True))
    # Older orders had no snapshot. Preserve the terms available at migration.
    op.execute("""
        UPDATE orders SET plan_snapshot = (
            SELECT json_object(
                'id', id, 'slug', slug, 'name', name, 'price_cents', price_cents,
                'currency', currency, 'period', period, 'disk_mb', disk_mb,
                'bandwidth_gb', bandwidth_gb, 'max_sites', max_sites,
                'max_databases', max_databases
            ) FROM plans WHERE plans.id = orders.plan_id
        )
        """)
    with op.batch_alter_table("orders", naming_convention=NAMING_CONVENTION) as batch:
        batch.drop_constraint(FK_NAME, type_="foreignkey")
        batch.alter_column("plan_id", existing_type=sa.Integer(), nullable=True)
        batch.alter_column("plan_snapshot", existing_type=sa.JSON(), nullable=False)
        batch.create_foreign_key(
            FK_NAME, "plans", ["plan_id"], ["id"], ondelete="SET NULL"
        )


def downgrade() -> None:
    connection = op.get_bind()
    if connection.exec_driver_sql(
        "SELECT 1 FROM orders WHERE plan_id IS NULL LIMIT 1"
    ).first():
        raise RuntimeError("Cannot downgrade while orders reference deleted plans.")
    with op.batch_alter_table("orders") as batch:
        batch.drop_constraint(FK_NAME, type_="foreignkey")
        batch.alter_column("plan_id", existing_type=sa.Integer(), nullable=False)
        batch.drop_column("plan_snapshot")
        batch.create_foreign_key(FK_NAME, "plans", ["plan_id"], ["id"])
