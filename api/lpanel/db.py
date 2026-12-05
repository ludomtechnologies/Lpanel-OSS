import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal, cast

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import URL, create_engine, event, inspect, make_url
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool


def db_path(db_url: str, *, require_absolute: bool = False) -> Path:
    error = "LPANEL_DB_URL must be a SQLite file URL (sqlite:///path)"
    try:
        url = make_url(db_url)
    except (ArgumentError, ValueError):
        raise ValueError(error) from None
    if (
        url.drivername != "sqlite"
        or url.host is not None
        or not url.database
        or url.database == ":memory:"
        or url.query
    ):
        raise ValueError(error)
    path = Path(url.database)
    if require_absolute and not path.is_absolute():
        raise ValueError("Installed LPANEL_DB_URL must use an absolute SQLite path")
    return path.absolute()


def create_db_engine(db_url: str, *, mode: Literal["ro", "rw", "rwc"] = "rw") -> Engine:
    engine = create_engine(
        URL.create(
            "sqlite",
            database=db_path(db_url).as_uri(),
            query={"uri": "true", "mode": mode},
        ),
        connect_args={
            "autocommit": sqlite3.LEGACY_TRANSACTION_CONTROL,
            "isolation_level": None,
            "timeout": 30,
        },
        hide_parameters=True,
        poolclass=NullPool,
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(dbapi_connection: sqlite3.Connection, _: object) -> None:
        dbapi_connection.execute("PRAGMA foreign_keys = ON").close()

    @event.listens_for(engine, "begin")
    def begin(connection: Connection) -> None:
        busy_timeout_ms = connection.get_execution_options().get(
            "sqlite_busy_timeout_ms"
        )
        if busy_timeout_ms is not None:
            connection.exec_driver_sql(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        # Serialize migrations and read-then-write operations that opt in.
        immediate = mode == "rwc" or connection.get_execution_options().get(
            "sqlite_begin_immediate", False
        )
        connection.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")

    return engine


@contextmanager
def write_transaction(
    db: Session, *, busy_timeout_ms: int | None = None
) -> Iterator[None]:
    with db.begin():
        db.connection(
            execution_options={
                "sqlite_begin_immediate": True,
                "sqlite_busy_timeout_ms": busy_timeout_ms,
            }
        )
        yield


def migration_config() -> Config:
    config = Config()
    config.set_main_option("script_location", "lpanel:migrations")
    return config


def _normalize_legacy_migration_revision(connection: Connection) -> None:
    heads = MigrationContext.configure(connection).get_current_heads()
    if len(heads) != 1:
        return

    # Parallel lanes used revision IDs that were already assigned on merge.
    revision = heads[0]
    schema = inspect(connection)
    replacement = f"{revision}a"
    if revision in {"0005", "0006"}:
        legacy = schema.has_table("account_id_sequence")
    elif revision == "0007":
        legacy = schema.has_table("settings")
    elif revision == "0013" and schema.has_table("phpmyadmin_tokens"):
        replacement = "0013d"
        legacy = True
    elif revision in {"0013", "0014"} and schema.has_table("phpmyadmin_update"):
        replacement = "0019" if revision == "0013" else "0020"
        legacy = True
    elif revision in {"0019", "0020"}:
        legacy = any(
            col["name"] == "upgrade_account_id" for col in schema.get_columns("orders")
        )
    elif revision == "0013":
        legacy = schema.has_table("site_domain_assignments")
        if schema.has_table("rebuild_dispatch"):
            replacement = "0013c"
            legacy = True
        elif any(
            col["name"] == "provision_error" for col in schema.get_columns("orders")
        ):
            replacement = "0013b"
            legacy = True
    elif revision == "0014":
        legacy = any(
            col["name"] == "signup_details"
            for col in schema.get_columns("email_tokens")
        )
    elif revision == "0025":
        if any(
            col["name"] == "app_install_credential"
            for col in schema.get_columns("jobs")
        ):
            replacement = "0025c"
            legacy = True
        else:
            legacy = any(
                index["name"] == "ix_sessions_expires_at"
                for index in schema.get_indexes("sessions")
            ) and all(
                col["name"] != "max_db_user_connections"
                for col in schema.get_columns("plans")
            )
    elif revision == "0026":
        replacement = "0026b"
        legacy = any(
            col["name"] == "laravel_limits" for col in schema.get_columns("plans")
        )
    elif revision == "0027":
        replacement = "0027a"
        legacy = any(
            col["name"] == "laravel_revision" for col in schema.get_columns("plans")
        )
    else:
        return

    if legacy:
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ? WHERE version_num = ?",
            (replacement, revision),
        )


@contextmanager
def migration_transaction(engine: Engine) -> Iterator[Connection]:
    with engine.connect() as connection:
        # Alembic batch migrations replace tables. SQLite would cascade deletes
        # from a dropped table into live child rows, even with deferred checks.
        # Set the pragma before BEGIN on this short-lived migration connection.
        raw_connection = cast(
            sqlite3.Connection, connection.connection.driver_connection
        )
        raw_connection.execute("PRAGMA foreign_keys = OFF").close()
        try:
            connection.execution_options(sqlite_begin_immediate=True)
            with connection.begin():
                yield connection
                if (
                    connection.exec_driver_sql("PRAGMA foreign_key_check").first()
                    is not None
                ):
                    raise CommandError(
                        "Database migration failed foreign key validation."
                    )
        finally:
            raw_connection.execute("PRAGMA foreign_keys = ON").close()


def migrate(db_url: str) -> None:
    engine = create_db_engine(db_url, mode="rwc")
    with migration_transaction(engine) as connection:
        _normalize_legacy_migration_revision(connection)
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


def current_revision(db_url: str) -> str:
    engine = create_db_engine(db_url, mode="ro")
    with engine.connect() as connection:
        revisions = MigrationContext.configure(connection).get_current_heads()
    if len(revisions) != 1:
        raise CommandError(
            "Expected a single database revision. Run lpanel db migrate."
        )
    return revisions[0]


def head_revision() -> str:
    head = ScriptDirectory.from_config(migration_config()).get_current_head()
    if head is None:
        raise CommandError("No database migrations found in this release.")
    return head
