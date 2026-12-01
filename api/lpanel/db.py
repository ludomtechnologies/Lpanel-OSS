import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError
from sqlalchemy import URL, create_engine, event, inspect, make_url
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool


def db_path(db_url: str, *, require_absolute: bool = False) -> Path:
    url = make_url(db_url)
    if (
        url.drivername != "sqlite"
        or url.host is not None
        or not url.database
        or url.database == ":memory:"
        or url.query
    ):
        raise ValueError("LPANEL_DB_URL must be a SQLite file URL (sqlite:///path)")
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
        # Serialize migrations and read-then-write operations that opt in.
        immediate = mode == "rwc" or connection.get_execution_options().get(
            "sqlite_begin_immediate", False
        )
        connection.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")

    return engine


@contextmanager
def write_transaction(db: Session) -> Iterator[None]:
    with db.begin():
        db.connection(execution_options={"sqlite_begin_immediate": True})
        yield


def migration_config() -> Config:
    config = Config()
    config.set_main_option("script_location", "lpanel:migrations")
    return config


def _normalize_account_migration_revision(connection: Connection) -> None:
    # The two lanes independently used 0005 and 0006. The account ID table
    # identifies the account lane at either of these legacy stamps.
    heads = MigrationContext.configure(connection).get_current_heads()
    if (
        len(heads) == 1
        and heads[0] in {"0005", "0006"}
        and inspect(connection).has_table("account_id_sequence")
    ):
        revision = heads[0]
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ? WHERE version_num = ?",
            (f"{revision}a", revision),
        )


def migrate(db_url: str) -> None:
    engine = create_db_engine(db_url, mode="rwc")
    with engine.begin() as connection:
        _normalize_account_migration_revision(connection)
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
