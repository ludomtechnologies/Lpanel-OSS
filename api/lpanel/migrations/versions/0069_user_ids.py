"""Keep user IDs from being reused after deletion."""

from alembic import op

revision = "0069"
down_revision = "0068"


def _rebuild_users(autoincrement: bool) -> None:
    if op.get_bind().exec_driver_sql("PRAGMA foreign_keys").scalar():
        raise RuntimeError("Use the LUDOM PANEL migration connection to rebuild users.")
    with op.batch_alter_table(
        "users", recreate="always", table_kwargs={"sqlite_autoincrement": autoincrement}
    ):
        pass


def upgrade() -> None:
    _rebuild_users(True)


def downgrade() -> None:
    _rebuild_users(False)
