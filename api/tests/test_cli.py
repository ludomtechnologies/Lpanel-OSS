import os
import socket
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from argon2 import PasswordHasher
from fastapi import FastAPI
from typer.testing import CliRunner

from lpanel import cli, db
from lpanel.environment import read_environment_file

runner = CliRunner()


def test_environment_file_uses_systemd_quoting(tmp_path: Path) -> None:
    config = tmp_path / "lpanel.conf"
    config.write_bytes(
        b"# comment with =\r\n"
        b" ; comment with =\n"
        b"line without an assignment\n"
        b"OLD=previous\n"
        b"OLD=replaced\n"
        b"EMPTY=\n"
        b" LEADING \t=  a  b'c' # literal  \r\n"
        b"UNQUOTED=before\\\n after\\!\\ \n"
        b"SINGLE='${DB_DIR} \\n\r\nnext'  \n"
        b'DOUBLE="${DB_DIR} \\$ \\q \\" \\\\ \\` \\\nnext"\n'
        b"""PARTS='first' " second" third"""
    )

    assert read_environment_file(config) == {
        "OLD": "replaced",
        "EMPTY": "",
        "LEADING": "a  b'c' # literal",
        "UNQUOTED": "before after! ",
        "SINGLE": "${DB_DIR} \\n\r\nnext",
        "DOUBLE": '${DB_DIR} $ \\q " \\ ` next',
        "PARTS": "first secondthird",
    }


@pytest.fixture
def db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    db_file = tmp_path / "panel % db.sqlite3"
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path / "etc-lpanel")
    monkeypatch.setenv("LPANEL_DB_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "1")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    original_umask = os.umask(0o022)
    try:
        yield db_file
    finally:
        os.umask(original_umask)


def test_serve_uses_installer_env(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(app: FastAPI, *, host: str, port: int, proxy_headers: bool) -> None:
        assert (host, port) == ("::1", 8091)
        assert proxy_headers is False
        assert app.state.settings.admin_domain == "admin.example.com"
        assert app.state.settings.smtp_port == 2525
        assert app.state.settings.auto_update is False
        assert app.state.settings.secret_key.get_secret_value() == "test-secret"

    monkeypatch.setattr(cli.uvicorn, "run", run)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.os, "umask", lambda mask: 0o077)
    monkeypatch.setenv("LPANEL_API_LISTEN", "[::1]:8091")
    monkeypatch.setenv("LPANEL_ADMIN_DOMAIN", "admin.example.com")
    monkeypatch.setenv("LPANEL_SMTP_PORT", "2525")
    monkeypatch.setenv("LPANEL_AUTO_UPDATE", "no")
    monkeypatch.setenv("LPANEL_SECRET_KEY", "test-secret")
    result = runner.invoke(cli.app, ["serve"])
    assert result.exit_code == 0, result.output


def test_db_commands_create_the_database_and_preserve_data(db_path: Path) -> None:
    heads = runner.invoke(cli.app, ["db", "heads"])
    assert heads.exit_code == 0, heads.output
    assert heads.stdout == "0022\n"

    current = runner.invoke(cli.app, ["db", "current"])
    assert current.exit_code != 0
    assert current.stdout == ""
    assert not db_path.exists()

    first = runner.invoke(cli.app, ["db", "migrate"])
    assert first.exit_code == 0, first.output
    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
    with closing(sqlite3.connect(db_path)) as connection, connection:
        tables = {
            name
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table'"
            )
        }
        assert tables == {
            "alembic_version",
            "users",
            "sessions",
            "email_tokens",
            "pending_signups",
            "auth_attempts",
            "settings",
            "plans",
            "orders",
            "accounts",
            "account_id_sequence",
            "pending_account_creates",
            "account_create_fences",
            "rebuild_dispatch",
            "sites",
            "site_id_sequence",
            "site_names",
            "site_domain_assignments",
            "client_operation_budgets",
            "databases",
            "sqlite_sequence",
            "certificates",
            "jobs",
            "outbox_emails",
            "phpmyadmin_update",
            "audit_log",
        }
        connection.execute("INSERT INTO jobs (kind, params) VALUES ('test', '{}')")

    second = runner.invoke(cli.app, ["db", "migrate"])
    assert second.exit_code == 0, second.output
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute("SELECT kind FROM jobs").fetchall() == [("test",)]

    current = runner.invoke(cli.app, ["db", "current"])
    assert current.exit_code == 0, current.output
    assert current.stdout == heads.stdout


def test_failed_migration_rolls_back_schema_changes(db_path: Path) -> None:
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute("CREATE TABLE plans (id INTEGER PRIMARY KEY)")

    result = runner.invoke(cli.app, ["db", "migrate"])
    assert result.exit_code != 0
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table'"
        ).fetchall() == [("plans",)]


@pytest.mark.parametrize("old_revision", ["0005", "0006"])
def test_migrate_from_account_lane_revision(db_path: Path, old_revision: str) -> None:
    db_url = f"sqlite:///{db_path}"
    engine = db.create_db_engine(db_url, mode="rwc")
    with engine.begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, f"{old_revision}a")
        connection.exec_driver_sql("UPDATE account_id_sequence SET last_id = 42")
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ?", (old_revision,)
        )

    db.migrate(db_url)

    assert db.current_revision(db_url) == "0022"
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT last_id FROM account_id_sequence"
        ).fetchone() == (42,)
        assert ("plans",) in connection.execute(
            "SELECT name FROM sqlite_sequence"
        ).fetchall()
        columns = {
            row[1]: row[3]
            for row in connection.execute("PRAGMA table_info(certificates)")
        }
        assert columns["expires_at"] == 0


@pytest.mark.parametrize(
    ("settings_revision", "recorded_revision"),
    [("0007a", "0007"), ("0013", "0013"), ("0014", "0014")],
)
def test_migrate_from_legacy_panel_settings_revision(
    db_path: Path, settings_revision: str, recorded_revision: str
) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, settings_revision)
        connection.exec_driver_sql(
            "INSERT INTO settings (key, value) VALUES ('signups_open', 'true')"
        )
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ?", (recorded_revision,)
        )

    db.migrate(db_url)

    assert db.current_revision(db_url) == "0022"
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT value FROM settings WHERE key = 'signups_open'"
        ).fetchone() == ("true",)
        assert connection.execute(
            "SELECT last_id FROM site_id_sequence"
        ).fetchone() == (0,)


def test_migrate_from_legacy_client_resources_revision(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0013a")
        connection.exec_driver_sql("UPDATE alembic_version SET version_num = '0013'")

    db.migrate(db_url)

    assert db.current_revision(db_url) == "0022"
    with closing(sqlite3.connect(db_path)) as connection:
        tables = {
            name
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table'"
            )
        }
    assert {"site_domain_assignments", "client_operation_budgets", "settings"} <= tables


def test_migrate_from_legacy_rebuild_dispatch_revision(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0013c")
        connection.exec_driver_sql(
            "INSERT INTO rebuild_dispatch (id, boot_id, deadline_ns) VALUES (1, 'boot', 123)"
        )
        connection.exec_driver_sql("UPDATE alembic_version SET version_num = '0013'")

    db.migrate(db_url)

    assert db.current_revision(db_url) == "0022"
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT boot_id, deadline_ns FROM rebuild_dispatch WHERE id = 1"
        ).fetchone() == ("boot", 123)


@pytest.mark.parametrize(
    ("phpmyadmin_revision", "recorded_revision", "next_check_at"),
    [
        ("0019", "0013", "2026-12-08 10:00:00"),
        ("0020", "0014", "2026-12-09 10:00:00"),
    ],
)
def test_migrate_from_legacy_phpmyadmin_revision(
    db_path: Path,
    phpmyadmin_revision: str,
    recorded_revision: str,
    next_check_at: str,
) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, phpmyadmin_revision)
        connection.exec_driver_sql("""
            UPDATE phpmyadmin_update
            SET auto_update = 0, checked_at = '2026-12-01 10:00:00'
            WHERE id = 1
            """)
        if phpmyadmin_revision == "0020":
            connection.exec_driver_sql(
                "UPDATE phpmyadmin_update SET next_check_at = ? WHERE id = 1",
                (next_check_at,),
            )
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ?", (recorded_revision,)
        )

    db.migrate(db_url)

    assert db.current_revision(db_url) == "0022"
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT auto_update, next_check_at FROM phpmyadmin_update WHERE id = 1"
        ).fetchone() == (0, next_check_at)


@pytest.mark.parametrize(
    ("signup_revision", "recorded_revision"),
    [
        ("0013b", "0013"),
        ("0014a", "0014"),
        ("0015", "0015"),
        ("0016", "0016"),
        ("0017", "0017"),
    ],
)
def test_migrate_from_legacy_signup_revision(
    db_path: Path, signup_revision: str, recorded_revision: str
) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0013b")
        connection.exec_driver_sql("""
            INSERT INTO users (id, email, password_hash, role, name)
            VALUES (1, 'client@example.test', 'unused', 'client', 'Client')
            """)
        connection.exec_driver_sql("""
            INSERT INTO plans (id, slug, name, description, price_cents, currency,
                period, disk_mb, bandwidth_gb, max_sites, max_databases, features)
            VALUES (1, 'starter', 'Starter', '', 0, 'USD', 'monthly', 500, 4, 1, 0, '[]')
            """)
        connection.exec_driver_sql("""
            INSERT INTO orders (user_id, plan_id, primary_domain, status, provision_error)
            VALUES (1, 1, 'client.test', 'failed', 'Provisioning failed')
            """)
        command.upgrade(config, signup_revision)
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ?", (recorded_revision,)
        )

    db.migrate(db_url)

    assert db.current_revision(db_url) == "0022"
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute("""
            SELECT provision_error, json_extract(plan_snapshot, '$.slug') FROM orders
            """).fetchone() == ("Provisioning failed", "starter")
        tables = {
            name
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_schema WHERE type = 'table'"
            )
        }
        assert {
            "settings",
            "site_domain_assignments",
            "client_operation_budgets",
            "pending_signups",
        } <= tables


def test_auth_migration_preserves_existing_admin(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0001")

    result = runner.invoke(
        cli.app,
        ["admin", "create", "--username", "admin", "--password-stdin"],
        input="existing-password\n",
    )
    assert result.exit_code == 0, result.output

    result = runner.invoke(cli.app, ["db", "migrate"])
    assert result.exit_code == 0, result.output
    assert db.current_revision(db_url) == "0022"
    with closing(sqlite3.connect(db_path)) as connection:
        (password_hash,) = connection.execute(
            "SELECT password_hash FROM users WHERE username = 'admin'"
        ).fetchone()
        assert PasswordHasher().verify(password_hash, "existing-password")
        (action, target, actor, details) = connection.execute(
            "SELECT action, target, user_id, details FROM audit_log"
        ).fetchone()
        assert (action, target, actor, details) == (
            "admin.create",
            "user:1",
            None,
            "{}",
        )


def test_admin_create_reads_stdin_and_rejects_duplicates(db_path: Path) -> None:
    migrated = runner.invoke(cli.app, ["db", "migrate"])
    assert migrated.exit_code == 0, migrated.output
    password = "A password with whitespace "
    args = ["admin", "create", "--username", "Admin", "--password-stdin"]
    no_email = runner.invoke(cli.app, args, input=f"{password}\n")
    assert no_email.exit_code == 0, no_email.output
    assert password not in no_email.output

    duplicate = runner.invoke(cli.app, args, input="different password\n")
    assert duplicate.exit_code != 0
    assert "already uses" in duplicate.stderr

    with_email = runner.invoke(
        cli.app,
        [
            "admin",
            "create",
            "--username",
            "other",
            "--password-stdin",
            "--email",
            "Other@example.com",
        ],
        input=f"{password}\n",
    )
    assert with_email.exit_code == 0, with_email.output

    with closing(sqlite3.connect(db_path)) as connection:
        first, second = connection.execute(
            "SELECT username, email, role, status, password_hash FROM users ORDER BY id"
        ).fetchall()
    assert first[:4] == ("admin", None, "admin", "active")
    assert second[:4] == ("other", "other@example.com", "admin", "active")
    for row in (first, second):
        assert row[4].startswith("$argon2id$")
        assert PasswordHasher().verify(row[4], password)


def test_admin_create_requires_stdin_password(db_path: Path) -> None:
    migrated = runner.invoke(cli.app, ["db", "migrate"])
    assert migrated.exit_code == 0, migrated.output
    args = ["admin", "create", "--username", "admin"]
    assert runner.invoke(cli.app, args).exit_code != 0
    assert (
        runner.invoke(cli.app, [*args, "--password-stdin"], input="\n").exit_code != 0
    )
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute("SELECT count(*) FROM users").fetchone() == (0,)


def test_admin_reset_password_revokes_credentials_under_restriction(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert runner.invoke(cli.app, ["db", "migrate"]).exit_code == 0
    args = ["--username", "Admin", "--password-stdin"]
    created = runner.invoke(cli.app, ["admin", "create", *args], input="old-password\n")
    assert created.exit_code == 0, created.output

    expires = datetime.now() + timedelta(hours=1)
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute(
            "INSERT INTO sessions"
            " (user_id, token_hash, csrf_token, ip, user_agent, expires_at)"
            " VALUES (1, 'session', 'csrf', '127.0.0.1', 'browser', ?)",
            (expires.isoformat(),),
        )
        connection.execute(
            "INSERT INTO email_tokens (user_id, kind, token_hash, expires_at)"
            " VALUES (1, 'reset', 'reset-token', ?), (1, 'verify', 'verify-token', ?)",
            (expires.isoformat(), expires.isoformat()),
        )
        connection.execute(
            "INSERT INTO users (username, email, name, role, password_hash)"
            " VALUES ('client', 'client@example.test', 'Client', 'client', 'untouched')"
        )

    monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
    monkeypatch.setenv(
        "LPANEL_LICENSE_TOKEN_FILE", str(db_path.parent / "missing.token")
    )
    missing = runner.invoke(
        cli.app,
        ["admin", "reset-password", "--username", "client", "--password-stdin"],
        input="new-password\n",
    )
    assert missing.exit_code == 1
    assert "Administrator not found" in missing.stderr
    result = runner.invoke(
        cli.app, ["admin", "reset-password", *args], input="new-password \n"
    )
    assert result.exit_code == 0, result.output
    assert "new-password" not in result.output

    with closing(sqlite3.connect(db_path)) as connection:
        (password_hash,) = connection.execute(
            "SELECT password_hash FROM users WHERE role = 'admin'"
        ).fetchone()
        assert PasswordHasher().verify(password_hash, "new-password ")
        assert connection.execute(
            "SELECT password_hash FROM users WHERE role = 'client'"
        ).fetchone() == ("untouched",)
        assert connection.execute("SELECT count(*) FROM sessions").fetchone() == (0,)
        assert connection.execute(
            "SELECT kind, used_at IS NOT NULL FROM email_tokens ORDER BY kind"
        ).fetchall() == [("reset", 1), ("verify", 0)]
        assert connection.execute(
            "SELECT target, user_id, ip, details FROM audit_log"
            " WHERE action = 'admin.reset_password'"
        ).fetchone() == ("user:1", None, None, "{}")


@pytest.mark.parametrize(
    "email",
    ["joël@example.test", "admin..ops@example.test", "admin@example.test(other)"],
)
def test_admin_create_rejects_unsupported_recovery_addresses(
    db_path: Path, email: str
) -> None:
    migrated = runner.invoke(cli.app, ["db", "migrate"])
    assert migrated.exit_code == 0, migrated.output

    result = runner.invoke(
        cli.app,
        [
            "admin",
            "create",
            "--username",
            "admin",
            "--email",
            email,
            "--password-stdin",
        ],
        input="admin-password\n",
    )
    assert result.exit_code == 1
    assert "Invalid admin email address" in result.stderr
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute("SELECT count(*) FROM users").fetchone() == (0,)
        assert connection.execute("SELECT count(*) FROM audit_log").fetchone() == (0,)


def test_doctor_reports_broken_and_healthy_services(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    socket_path = db_path.parent / "agent.sock"
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(socket_path))

    failed = runner.invoke(cli.app, ["doctor"])
    assert failed.exit_code != 0
    assert "Database check failed" in failed.stdout
    assert "Agent socket check failed" in failed.stdout
    assert not db_path.exists()

    migrated = runner.invoke(cli.app, ["db", "migrate"])
    assert migrated.exit_code == 0, migrated.output
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as agent:
        agent.bind(str(socket_path))
        agent.listen()
        healthy = runner.invoke(cli.app, ["doctor"])
    assert healthy.exit_code == 0, healthy.output
    assert "Database OK" in healthy.stdout
    assert "Agent socket OK" in healthy.stdout


@pytest.mark.parametrize("command", [("db", "migrate"), ("serve",)])
def test_root_cli_drops_privileges_before_db_or_app_setup(
    monkeypatch: pytest.MonkeyPatch, command: tuple[str, ...]
) -> None:
    calls: list[tuple[object, ...]] = []
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        cli.pwd,
        "getpwnam",
        lambda name: SimpleNamespace(pw_name=name, pw_uid=123, pw_gid=456),
    )
    monkeypatch.setattr(
        cli.os, "initgroups", lambda *args: calls.append(("groups", *args))
    )
    monkeypatch.setattr(cli.os, "setgid", lambda gid: calls.append(("gid", gid)))
    monkeypatch.setattr(cli.os, "setuid", lambda uid: calls.append(("uid", uid)))
    monkeypatch.setattr(cli.os, "umask", lambda mask: calls.append(("umask", mask)))
    monkeypatch.setattr(cli.db, "migrate", lambda url: calls.append(("db", url)))
    monkeypatch.setattr(
        cli, "create_app", lambda settings: calls.append(("app", settings.db_url))
    )
    monkeypatch.setattr(cli.uvicorn, "run", lambda *args, **kwargs: None)
    monkeypatch.setenv("LPANEL_DB_URL", "sqlite:///panel.db")

    result = runner.invoke(cli.app, list(command))

    assert result.exit_code == 0, result.output
    assert calls == [
        ("groups", "lpanel", 456),
        ("gid", 456),
        ("uid", 123),
        ("umask", 0o077),
        ("app" if command == ("serve",) else "db", "sqlite:///panel.db"),
    ]
