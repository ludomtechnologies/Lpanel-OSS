import asyncio
import hashlib
import json
import os
import socket
import sqlite3
import stat
import subprocess
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from argon2 import PasswordHasher
from conftest import FakeAgent
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.orm import Session
from typer.testing import CliRunner, Result

from lpanel import cli, db
from lpanel.config import Settings
from lpanel.environment import read_environment_file
from lpanel.models import AuditLog, DnsZone, User
from lpanel.models import Session as LoginSession
from lpanel.services import auth, doctor, system

HEAD_REVISION = "0090"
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
    def run(
        app: FastAPI,
        *,
        host: str,
        port: int,
        proxy_headers: bool,
        ws: str,
        ws_max_size: int,
        ws_per_message_deflate: bool,
    ) -> None:
        assert (host, port) == ("::1", 8091)
        assert proxy_headers is False
        assert (ws, ws_max_size, ws_per_message_deflate) == (
            "wsproto",
            16 * 1024 + 1,
            False,
        )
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
    assert heads.stdout == f"{HEAD_REVISION}\n"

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
            "remembered_devices",
            "api_keys",
            "resellers",
            "account_invitations",
            "email_tokens",
            "pending_signups",
            "auth_attempts",
            "login_events",
            "login_journal_checkpoint",
            "nodes",
            "node_join_tokens",
            "node_join_receipts",
            "settings",
            "plans",
            "orders",
            "accounts",
            "billing_invoices",
            "checkout_attempts",
            "billing_schedules",
            "billing_entries",
            "billing_reminders",
            "paypal_checkouts",
            "paypal_events",
            "maya_settings",
            "stripe_customers",
            "stripe_events",
            "dedicated_ip_reservations",
            "reseller_bandwidth_usage",
            "account_backups",
            "account_backup_schedules",
            "wordpress_update_rules",
            "remote_backup_copies",
            "terminal_owner_budgets",
            "account_ssh_keys",
            "account_id_sequence",
            "pending_account_creates",
            "account_create_fences",
            "rebuild_dispatch",
            "sites",
            "webdav_logins",
            "git_repositories",
            "git_deploy_keys",
            "mail_dns",
            "mail_domain_authorizations",
            "mail_list_members",
            "mail_list_posts",
            "mail_settings",
            "mail_spam_settings",
            "mail_submission_usage",
            "mail_submission_reservations",
            "mail_tracking_ownership",
            "site_id_sequence",
            "site_names",
            "site_domain_assignments",
            "client_operation_budgets",
            "databases",
            "dns_replicas",
            "dns_zones",
            "phpmyadmin_tokens",
            "sqlite_sequence",
            "certificates",
            "monitoring_servers",
            "monitoring_buckets",
            "monitoring_targets",
            "monitoring_months",
            "monitoring_incidents",
            "jobs",
            "outbox_emails",
            "notification_preferences",
            "notification_deliveries",
            "phpmyadmin_update",
            "audit_log",
            "guard_alerts",
        }
        connection.execute("INSERT INTO jobs (kind, params) VALUES ('test', '{}')")

    second = runner.invoke(cli.app, ["db", "migrate"])
    assert second.exit_code == 0, second.output
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute("SELECT kind FROM jobs").fetchall() == [("test",)]

    current = runner.invoke(cli.app, ["db", "current"])
    assert current.exit_code == 0, current.output
    assert current.stdout == heads.stdout


def test_migrate_preserves_existing_full_backup_metadata(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    engine = db.create_db_engine(db_url, mode="rwc")
    with engine.begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0041")
        connection.exec_driver_sql(
            "INSERT INTO jobs (id, kind, status, params) VALUES (1, 'account.backup', 'ok', '{}')"
        )
        connection.exec_driver_sql(
            "INSERT INTO account_backups "
            "(id, account_id, job_id, size_bytes, databases, remote_status) "
            "VALUES (?, 42, 1, 512, '[]', 'disabled')",
            ("a" * 32,),
        )

    db.migrate(db_url)
    db.migrate(db_url)
    with engine.connect() as connection:
        assert connection.exec_driver_sql(
            "SELECT id, size_bytes, base_archive, remote_attempts, remote_retry_at "
            "FROM account_backups"
        ).one() == ("a" * 32, 512, None, 0, None)
    engine.dispose()


def test_mail_dns_migration_marks_only_untouched_default_spf(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    engine = db.create_db_engine(db_url, mode="rwc")
    with db.migration_transaction(engine) as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0082")
        for domain, spf in (
            ("untouched.example", "v=spf1 mx -all"),
            ("owner-edited.example", "v=spf1 mx -all"),
            ("custom.example", "v=spf1 ip4:8.8.8.8 -all"),
        ):
            records = [{"name": "@", "type": "TXT", "ttl": 300, "value": spf}]
            connection.exec_driver_sql(
                "INSERT INTO dns_zones (domain, site_id, account_id, owner_user_id, "
                "records, nameservers, revision, published_revision, retiring, failed, "
                "retry_at, deadline_ns) VALUES (?, 1, 1, 1, ?, '[]', 3, 3, 0, 0, 0, 0)",
                (domain, json.dumps(records)),
            )
        connection.exec_driver_sql(
            "INSERT INTO audit_log (action, target, details) "
            "VALUES ('dns.change', 'dns:owner-edited.example', '{}')"
        )

    db.migrate(db_url)
    with Session(engine) as session:
        for domain, expected in (
            ("untouched.example", ["template-spf"]),
            ("owner-edited.example", []),
            ("custom.example", []),
        ):
            zone = session.get(DnsZone, domain)
            assert zone is not None and zone.record_sources == expected
    engine.dispose()


def test_migrate_from_r7_4_indexes_quarantine_receipts(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0058")
        connection.exec_driver_sql(
            "INSERT INTO audit_log (action, target, details) VALUES (?, ?, '{}')",
            ("guard.auto_quarantine", "guard:fixture"),
        )

    db.migrate(db_url)
    assert db.current_revision(db_url) == HEAD_REVISION
    lookup = "SELECT id FROM audit_log WHERE action = ? AND target = ? LIMIT 1"
    params = ("guard.auto_quarantine", "guard:fixture")
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(lookup, params).fetchone() == (1,)
        plan = connection.execute(f"EXPLAIN QUERY PLAN {lookup}", params).fetchall()
        assert any("ix_audit_log_action_target" in row[3] for row in plan), plan


def test_notification_retry_migration_preserves_deliveries_and_ids(
    db_path: Path,
) -> None:
    db_url = f"sqlite:///{db_path}"
    engine = db.create_db_engine(db_url, mode="rwc")
    config = db.migration_config()
    insert_delivery = """
        INSERT INTO notification_deliveries
            (user_id, role, channel, kind, subject, event_key, message, status,
             attempts, created_at, finished_at)
        VALUES (1, 'admin', 'webhook', 'update_available', 'panel', ?, 'Update', ?,
                1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    """
    with db.migration_transaction(engine) as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0074")
        connection.exec_driver_sql(
            "INSERT INTO users (id, role, username, password_hash, name) "
            "VALUES (1, 'admin', 'admin', '', 'Test')"
        )
        connection.exec_driver_sql(insert_delivery, ("1.0.0", "failed"))
        connection.exec_driver_sql(insert_delivery, ("2.0.0", "sent"))
        connection.exec_driver_sql("DELETE FROM notification_deliveries WHERE id = 2")

    db.migrate(db_url)
    with db.migration_transaction(engine) as connection:
        retry = connection.exec_driver_sql(insert_delivery, ("1.0.0", "sent"))
        assert retry.lastrowid == 3
        assert connection.exec_driver_sql(
            "SELECT id, status FROM notification_deliveries ORDER BY id"
        ).all() == [(1, "failed"), (3, "sent")]
        config.attributes["connection"] = connection
        command.downgrade(config, "0074")
        assert connection.exec_driver_sql(
            "SELECT id, status FROM notification_deliveries"
        ).all() == [(3, "sent")]
    engine.dispose()


def test_migrate_billing_checkout_and_payment_history(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    engine = db.create_db_engine(db_url, mode="rwc")
    with db.migration_transaction(engine) as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0085")
        for attempt, session_id, paid_at in (
            ("reserved", None, None),
            ("open", "cs_test_open", None),
            ("paid", "cs_test_paid", "2026-12-19 10:30:00"),
        ):
            connection.exec_driver_sql(
                """
                INSERT INTO billing_invoices (
                    owner_id, issuer_name, customer_name, customer_email, description,
                    currency, subtotal_cents, tax_basis_points, tax_cents, total_cents,
                    issued_at, due_on, billing_period, test_mode, checkout_token,
                    checkout_started_at, checkout_session_id, paid_at, cancel_requested_at
                ) VALUES (
                    1, 'Hosting', 'Client', 'client@example.test', 'Hosting plan',
                    'USD', 1000, 0, 0, 1000, '2026-12-19', '2026-12-19',
                    'monthly', 1, ?, '2026-12-19 10:00:00', ?, ?, '2026-12-19 10:15:00'
                )
                """,
                (attempt, session_id, paid_at),
            )
        connection.exec_driver_sql(
            "INSERT INTO stripe_events VALUES ('evt_paid', 3, '2026-12-19 10:30:01')"
        )
    db.migrate(db_url)
    with engine.connect() as connection:
        assert connection.exec_driver_sql(
            "SELECT token, session_id, outcome FROM checkout_attempts ORDER BY invoice_id"
        ).all() == [
            ("reserved", None, None),
            ("open", "cs_test_open", None),
            ("paid", "cs_test_paid", "paid"),
        ]
        assert connection.exec_driver_sql(
            "SELECT paid_needs_refund FROM billing_invoices ORDER BY id"
        ).scalars().all() == [0, 0, 1]
        assert (
            connection.exec_driver_sql(
                "SELECT target FROM audit_log WHERE action = 'billing.invoice_paid_needs_refund'"
            ).scalar_one()
            == "invoice:3"
        )
        assert connection.exec_driver_sql(
            "SELECT id, invoice_id FROM stripe_events"
        ).one() == ("evt_paid", 3)
    with db.migration_transaction(engine) as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0085")
        assert connection.exec_driver_sql(
            "SELECT checkout_token, checkout_session_id FROM billing_invoices ORDER BY id"
        ).all() == [
            ("reserved", None),
            ("open", "cs_test_open"),
            ("paid", "cs_test_paid"),
        ]
    engine.dispose()


def test_migrate_from_live_fix_node_release(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    config = db.migration_config()
    scripts = ScriptDirectory.from_config(config)
    # Pin the files from 2bad82a without requiring Git in the test environment.
    for revision, digest in {
        "0031": "81e2b465c6ebc6bd5ecb405d6bbb2806f858e009515d240ec6e52a9e5d16873d",
        "0032": "124e99ea292058bc4f68d41e9f1f9ad1f14e2d2e2903a6db557e0694cc4f8b97",
    }.items():
        script = scripts.get_revision(revision)
        assert script is not None
        assert hashlib.sha256(Path(script.path).read_bytes()).hexdigest() == digest

    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0032")
        connection.exec_driver_sql(
            """INSERT INTO nodes (
                id, name, types, network, address, port, version, status,
                missed_heartbeats, cert_fingerprint, install_secret_hash,
                install_expires_at
            ) VALUES (
                'nd_existing', 'app-node', '["app"]', 'private', '192.0.2.10',
                7443, '1.0.0', 'online', 0, ?, ?, '2026-12-04 01:00:00'
            )""",
            ("a" * 64, "b" * 64),
        )
        original_node = connection.exec_driver_sql("SELECT * FROM nodes").one()

    assert db.current_revision(db_url) == "0032"
    result = runner.invoke(cli.app, ["db", "migrate"])
    assert result.exit_code == 0, result.output
    assert scripts.get_heads() == [HEAD_REVISION]
    assert db.current_revision(db_url) == HEAD_REVISION
    with db.create_db_engine(db_url, mode="ro").connect() as connection:
        assert connection.exec_driver_sql("SELECT * FROM nodes").one() == original_node


@pytest.mark.parametrize("lane_revision", ["0025", "0025a"])
def test_migrate_from_either_0025_schema(db_path: Path, lane_revision: str) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, lane_revision)
        if lane_revision == "0025a":
            connection.exec_driver_sql(
                "UPDATE alembic_version SET version_num = '0025'"
            )
        connection.exec_driver_sql(
            "INSERT INTO jobs (kind, params) VALUES ('test', '{}')"
        )

    for _ in range(2):
        assert runner.invoke(cli.app, ["db", "migrate"]).exit_code == 0
    assert db.current_revision(db_url) == HEAD_REVISION
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute("SELECT kind FROM jobs").fetchall() == [("test",)]
        assert "max_db_user_connections" in {
            row[1] for row in connection.execute("PRAGMA table_info(plans)")
        }
        for table in ("sessions", "email_tokens"):
            assert f"ix_{table}_expires_at" in {
                row[1] for row in connection.execute(f"PRAGMA index_list({table})")
            }


def test_existing_git_push_key_does_not_gain_deployment_permission(
    db_path: Path,
) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0045")
        connection.exec_driver_sql("""
            INSERT INTO users (id, email, password_hash, role, name)
            VALUES (1, 'client@example.test', 'unused', 'client', 'Client')
            """)
        connection.exec_driver_sql("""
            INSERT INTO plans (id, slug, name, description, price_cents, currency,
                period, disk_mb, bandwidth_gb, max_sites, max_databases, features)
            VALUES (1, 'starter', 'Starter', '', 0, 'USD', 'monthly', 1024, 4, 1, 0, '[]')
            """)
        connection.exec_driver_sql("""
            INSERT INTO accounts (id, owner_user_id, plan_id, username)
            VALUES (1, 1, 1, 'client')
            """)
        connection.exec_driver_sql("""
            INSERT INTO sites (id, account_id, domain, aliases, php_version)
            VALUES (1, 1, 'client.example.test', '[]', '8.3')
            """)
        connection.exec_driver_sql("""
            INSERT INTO git_repositories (id, site_id, name, status, https_enabled, deploy_on_push)
            VALUES ('repo', 1, 'repo', 'ready', 1, 1)
            """)
        connection.exec_driver_sql("""
            INSERT INTO git_deploy_keys (id, repository_id, label, secret_hash, can_push)
            VALUES ('key', 'repo', 'CI', 'unused', 1)
            """)
    db.migrate(db_url)
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT can_push, can_deploy FROM git_deploy_keys WHERE id = 'key'"
        ).fetchone() == (1, 0)
        assert connection.execute(
            "SELECT deploy_on_push, pending_deployment FROM git_repositories WHERE id = 'repo'"
        ).fetchone() == (1, None)


@pytest.mark.parametrize(
    ("lane_revision", "unique_revision"),
    [
        ("0025", "0025c"),
        ("0026", "0026b"),
        ("0027", "0027a"),
        ("0028", "0028"),
    ],
)
def test_migrate_from_app_wizard_lane(
    db_path: Path, lane_revision: str, unique_revision: str
) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, unique_revision)
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ?", (lane_revision,)
        )
        connection.exec_driver_sql(
            "INSERT INTO jobs (kind, params, app_install_credential)"
            " VALUES ('appinstall.run', '{}', 'encrypted')"
        )

    db.migrate(db_url)
    db.migrate(db_url)
    assert db.current_revision(db_url) == HEAD_REVISION
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT app_install_credential FROM jobs"
        ).fetchall() == [("encrypted",)]
        assert "database_quota" in {
            row[1] for row in connection.execute("PRAGMA table_info(accounts)")
        }
        assert {"max_db_user_connections", "revision", "laravel_limits"} <= {
            row[1] for row in connection.execute("PRAGMA table_info(plans)")
        }
        assert "launch_ip" in {
            row[1] for row in connection.execute("PRAGMA table_info(phpmyadmin_tokens)")
        }


def test_failed_migration_rolls_back_schema_changes(db_path: Path) -> None:
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute("CREATE TABLE plans (id INTEGER PRIMARY KEY)")

    result = runner.invoke(cli.app, ["db", "migrate"])
    assert result.exit_code != 0
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table'"
        ).fetchall() == [("plans",)]


@pytest.mark.parametrize("legacy_revision", [None, "0019", "0020"])
def test_migrate_backfills_provisioned_disk_from_completed_receipts(
    db_path: Path,
    legacy_revision: str | None,
) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0019a")
        connection.exec_driver_sql("""
            INSERT INTO users (id, email, password_hash, role, name)
            VALUES (1, 'client@example.test', 'unused', 'client', 'Client')
            """)
        connection.exec_driver_sql("""
            INSERT INTO plans (id, slug, name, description, price_cents, currency,
                period, disk_mb, bandwidth_gb, max_sites, max_databases, features)
            VALUES (1, 'starter', 'Starter', '', 0, 'USD', 'monthly', 1024, 4, 1, 0, '[]')
            """)
        connection.exec_driver_sql("""
            INSERT INTO accounts (id, owner_user_id, plan_id, username)
            VALUES (1, 1, 1, 'confirmed'), (2, 1, 1, 'uncertain'), (3, 1, 1, 'different')
            """)
        connection.exec_driver_sql("""
            INSERT INTO audit_log (action, target, details) VALUES
                ('account.create', 'account:1', '{"username":"confirmed","disk_mb":512}'),
                ('account.create_requested', 'account:2', '{"username":"uncertain","disk_mb":512}'),
                ('account.create', 'account:3', '{"username":"oldname","disk_mb":512}')
            """)
        if legacy_revision == "0020":
            command.upgrade(config, "0020a")
        if legacy_revision is not None:
            connection.exec_driver_sql(
                "UPDATE alembic_version SET version_num = ?", (legacy_revision,)
            )

    db.migrate(db_url)

    assert db.current_revision(db_url) == HEAD_REVISION
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT auto_update FROM phpmyadmin_update WHERE id = 1"
        ).fetchone() == (1,)
        assert connection.execute(
            "SELECT id, provisioned_disk_mb FROM accounts ORDER BY id"
        ).fetchall() == [(1, 512), (2, None), (3, None)]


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

    assert db.current_revision(db_url) == HEAD_REVISION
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

    assert db.current_revision(db_url) == HEAD_REVISION
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT value FROM settings WHERE key = 'signups_open'"
        ).fetchone() == ("true",)
        assert connection.execute(
            "SELECT last_id FROM site_id_sequence"
        ).fetchone() == (0,)


@pytest.mark.parametrize(
    ("initial_revision", "recorded_revision"), [("0013d", "0013"), ("0022", "0022")]
)
def test_migrate_phpmyadmin_signon_and_schedule_lanes(
    db_path: Path, initial_revision: str, recorded_revision: str
) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, initial_revision)
        connection.exec_driver_sql(
            "UPDATE alembic_version SET version_num = ?", (recorded_revision,)
        )

    db.migrate(db_url)

    assert db.current_revision(db_url) == HEAD_REVISION
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM phpmyadmin_tokens"
        ).fetchone() == (0,)
        assert connection.execute(
            "SELECT auto_update FROM phpmyadmin_update WHERE id = 1"
        ).fetchone() == (1,)


def test_migrate_from_legacy_client_resources_revision(db_path: Path) -> None:
    db_url = f"sqlite:///{db_path}"
    with db.create_db_engine(db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0013a")
        connection.exec_driver_sql("UPDATE alembic_version SET version_num = '0013'")

    db.migrate(db_url)

    assert db.current_revision(db_url) == HEAD_REVISION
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

    assert db.current_revision(db_url) == HEAD_REVISION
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

    assert db.current_revision(db_url) == HEAD_REVISION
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

    assert db.current_revision(db_url) == HEAD_REVISION
    with closing(sqlite3.connect(db_path)) as connection:
        assert connection.execute("""
            SELECT provision_error, json_extract(plan_snapshot, '$.slug'), upgrade_account_id
            FROM orders
            """).fetchone() == ("Provisioning failed", "starter", None)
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
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, name, role, password_hash) "
            "VALUES (1, 'admin', 'admin', 'admin', ?)",
            (PasswordHasher().hash("existing-password"),),
        )
        connection.exec_driver_sql(
            "INSERT INTO audit_log (action, target, details) "
            "VALUES ('admin.create', 'user:1', '{}')"
        )

    result = runner.invoke(cli.app, ["db", "migrate"])
    assert result.exit_code == 0, result.output
    assert db.current_revision(db_url) == HEAD_REVISION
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


@pytest.mark.parametrize("length", [11, 129])
def test_admin_password_setters_reject_out_of_range_lengths(
    db_path: Path, length: int
) -> None:
    assert runner.invoke(cli.app, ["db", "migrate"]).exit_code == 0
    args = ["--username", "Admin", "--password-stdin"]
    invalid = "x" * length + "\n"
    rejected = runner.invoke(cli.app, ["admin", "create", *args], input=invalid)
    assert rejected.exit_code == 1
    assert "12 to 128 characters" in rejected.stderr
    assert (
        runner.invoke(
            cli.app, ["admin", "create", *args], input="old-password\n"
        ).exit_code
        == 0
    )
    rejected = runner.invoke(cli.app, ["admin", "reset-password", *args], input=invalid)
    assert rejected.exit_code == 1
    assert "12 to 128 characters" in rejected.stderr


def test_admin_reset_password_revokes_credentials_under_restriction(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert runner.invoke(cli.app, ["db", "migrate"]).exit_code == 0
    args = ["--username", "Admin", "--password-stdin"]
    created = runner.invoke(cli.app, ["admin", "create", *args], input="old-password\n")
    assert created.exit_code == 0, created.output

    expires = datetime.now() + timedelta(hours=1)
    with closing(sqlite3.connect(db_path)) as connection, connection:
        identity = auth.token_hash("admin")
        connection.executemany(
            "INSERT INTO auth_attempts (scope, subject, attempted_at) VALUES (?, ?, ?)",
            [
                ("admin:login:identity", identity, expires.isoformat()),
                (f"admin:login:pair:{identity}", "192.0.2.1", expires.isoformat()),
                ("admin:login:ip", "192.0.2.1", expires.isoformat()),
            ],
        )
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
        connection.executemany(
            "INSERT INTO api_keys (id, user_id, role, name, token_hash, scopes,"
            " allowed_ips, created_at, expires_at, rate_window, rate_count)"
            " VALUES (?, ?, ?, 'Test key', ?, '{}', '[]', CURRENT_TIMESTAMP, ?, 0, 0)",
            [
                (role, user_id, role, auth.token_hash(role), expires.isoformat())
                for user_id, role in ((1, "admin"), (2, "client"))
            ],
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
    assert "API keys were revoked." in result.output

    with closing(sqlite3.connect(db_path)) as connection:
        (password_hash,) = connection.execute(
            "SELECT password_hash FROM users WHERE role = 'admin'"
        ).fetchone()
        assert PasswordHasher().verify(password_hash, "new-password ")
        assert connection.execute(
            "SELECT password_hash FROM users WHERE role = 'client'"
        ).fetchone() == ("untouched",)
        assert connection.execute("SELECT count(*) FROM sessions").fetchone() == (0,)
        assert connection.execute("SELECT id FROM api_keys").fetchall() == [("client",)]
        assert connection.execute("SELECT scope FROM auth_attempts").fetchall() == [
            ("admin:login:ip",)
        ]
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


def test_doctor_reports_retained_nginx_proxy_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    warning = tmp_path / "nginx-proxy-group.warning"
    monkeypatch.setattr(doctor, "_NGINX_PROXY_WARNING", warning)
    monkeypatch.setattr(doctor.os, "geteuid", lambda: 0)
    monkeypatch.setattr(doctor, "_run", lambda *args: "")
    assert doctor.nginx_check()[1]
    warning.touch()
    assert doctor.nginx_check()[1]
    warning.write_text("Retained the proxy group grant.\n")
    _, healthy, detail = doctor.nginx_check()
    assert not healthy
    assert "Rollback retained the lpanel-nginx proxy group grant" in detail


def test_doctor_reports_broken_and_healthy_services(
    db_path: Path, monkeypatch: pytest.MonkeyPatch, fake_agent: FakeAgent
) -> None:
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(fake_agent.socket_path))
    config_dir = db_path.with_name("etc-lpanel")
    config_dir.mkdir()
    config = config_dir / "lpanel.conf"
    config.write_text(
        f'LPANEL_DB_URL="sqlite:///{db_path}"\n'
        f'LPANEL_AGENT_SOCKET="{fake_agent.socket_path}"\n'
        'LPANEL_ADMIN_DOMAIN="admin.example.test"\n'
        'LPANEL_PANEL_DOMAIN="panel.example.test"\n'
        'LPANEL_LANDING_DOMAIN="example.test"\n'
        'LPANEL_MAIL_HOST="mail.example.test"\n'
        'LPANEL_ACCOUNT_PORTAL_DOMAIN="account.example.test"\n'
        'LPANEL_PUBLIC_IP="192.0.2.2"\n'
    )
    (config_dir / "secrets.env").touch()

    php_root = db_path.parent / "php"
    (php_root / "8.4" / "fpm").mkdir(parents=True)
    (php_root / "8.3" / "fpm").mkdir(parents=True)
    monkeypatch.setattr(doctor, "_PHP_ROOT", php_root)
    broken = True
    root_only_socket = False
    ran: list[tuple[str, ...]] = []
    privileges_dropped = False
    prepare_db_access = cli._prepare_db_access
    agent_socket = doctor._agent_socket

    def drop_privileges() -> None:
        nonlocal privileges_dropped
        prepare_db_access()
        privileges_dropped = True

    def probe_agent(path: Path) -> str:
        if root_only_socket and privileges_dropped:
            raise PermissionError("Root-only agent socket")
        if not root_only_socket:
            assert privileges_dropped
        return agent_socket(path)

    def run_doctor() -> Result:
        nonlocal privileges_dropped
        privileges_dropped = False
        return runner.invoke(cli.app, ["doctor"])

    def run(
        argv: tuple[str, ...], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        assert not kwargs.get("shell")
        ran.append(argv)
        if argv[-1] == "-t":
            assert not privileges_dropped
        else:
            assert privileges_dropped
        if argv[0] == "/usr/bin/ss":
            assert argv[-1] == "sport = :3306"
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if argv[1] == "list-unit-files":
            return subprocess.CompletedProcess(
                argv, 0, stdout="php8.4-fpm.service enabled enabled\n", stderr=""
            )
        if argv[1] == "show":
            if argv[-1] == "postfix.service":
                state = "exited" if broken else "running"
            else:
                assert argv[-1] == "postfix@-.service"
                state = "dead"
            return subprocess.CompletedProcess(argv, 0, stdout=state, stderr="")
        if broken and argv[-1] == "mariadb.service":
            return subprocess.CompletedProcess(argv, 3, stdout="inactive", stderr="")
        if broken and argv[-1] == "-t":
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="syntax error"
            )
        return subprocess.CompletedProcess(argv, 0, stdout="active", stderr="")

    def resolve(domain: str, port: int, *, type: int) -> list[tuple[object, ...]]:
        assert (port, type) == (443, socket.SOCK_STREAM)
        if broken and domain == "panel.example.test":
            raise socket.gaierror("No DNS address")
        ip = "192.0.2.99" if broken and domain == "admin.example.test" else "192.0.2.2"
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, port))]

    def certificate(domain: str) -> str:
        if broken and domain == "mail.example.test":
            raise ValueError("Certificate expired at 2020-01-01.")
        return "Expires at 2030-01-01."

    def portal(domain: str, path: str) -> str:
        assert domain == "account.example.test"
        assert path in {"/terms", "/api/health"}
        if broken and path == "/api/health":
            raise ValueError("Portal returned HTTP 502.")
        return "Portal returned HTTP 200."

    def disk_space(path: Path) -> str:
        if broken and path == Path("/"):
            raise ValueError("No free blocks or inodes available.")
        return "1024 bytes available."

    monkeypatch.setattr(doctor.subprocess, "run", run)
    monkeypatch.setattr(cli.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=1000))
    monkeypatch.setattr(cli, "_prepare_db_access", drop_privileges)
    monkeypatch.setattr(doctor, "_agent_socket", probe_agent)
    monkeypatch.setattr(doctor.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(doctor, "_certificate", certificate)
    monkeypatch.setattr(doctor, "_account_portal", portal)
    monkeypatch.setattr(doctor, "_disk_space", disk_space)
    monkeypatch.setattr(doctor, "_CLOUDFLARE_CACHE", db_path.parent / "missing-cf-ips")
    status_file = db_path.parent / "update-status.json"
    monkeypatch.setattr(system, "UPDATE_STATUS_FILE", status_file)
    monkeypatch.setattr(system, "_UPDATER_UID", os.stat(db_path.parent).st_uid)
    status = {
        "state": "failed",
        "message": "Activation failed.",
        "current": "1.0.0",
        "latest": "1.1.0",
        "channel": "stable",
        "auto_update": True,
        "checked_at": "2026-12-01T00:00:00Z",
    }
    status_file.write_text(json.dumps(status))

    failed = run_doctor()
    assert failed.exit_code == 1, failed.output
    for check in (
        "Database",
        "Agent socket",
        "Service mariadb",
        "Service postfix",
        "nginx configuration",
        "DNS admin (admin.example.test)",
        "DNS panel (panel.example.test)",
        "Certificate mail (mail.example.test)",
        "Account portal API",
        "Disk space /",
        "Update status",
    ):
        assert f"{check} check failed" in failed.stdout
    assert "Certificate admin (admin.example.test) OK" in failed.stdout
    assert "DNS account portal (account.example.test) OK" in failed.stdout
    assert "Account portal web OK" in failed.stdout
    assert "postfix@-.service is dead" in failed.stdout
    assert not db_path.exists()
    assert ("/usr/sbin/nginx", "-t") in ran
    assert ("/usr/bin/systemctl", "is-active", "--", "php8.4-fpm.service") in ran
    assert not any(argv[-1] == "php8.3-fpm.service" for argv in ran)

    broken = False
    status_file.write_text(json.dumps({**status, "state": "available"}))
    migrated = runner.invoke(cli.app, ["db", "migrate"])
    assert migrated.exit_code == 0, migrated.output

    async def check_running_agent() -> tuple[
        Result, Result, Result, Result, Result, Result
    ]:
        nonlocal root_only_socket
        datadir = "/var/lib/mariadb"
        quota_reason = f"an enforced XFS project quota is unavailable on {datadir}"
        quota_ready = {"datadir": datadir, "reason": None}
        healthy_info = {"health": {"status": "ok", "recovery_errors": []}}
        degraded_info = {
            "health": {
                "status": "degraded",
                "recovery_errors": [
                    {
                        "service": "Mail admission",
                        "message": "Mail admission is enabled but its Postfix socket is not answering. Mail may be deferred.",
                    },
                    {
                        "service": "shop.example.test",
                        "message": "WAF inactive: storage missing",
                    },
                    {
                        "service": "Hosted nginx logs",
                        "message": "Account quota and site traffic collection cannot open the log directory: /var/log/nginx/domains: untrusted config or backup directory",
                    },
                ],
            }
        }
        for result in (
            {"pong": True},
            healthy_info,
            quota_ready,
            {"pong": True},
            degraded_info,
            quota_ready,
            {"pong": True},
            healthy_info,
            {"datadir": datadir, "reason": quota_reason},
            {"datadir": datadir, "reason": ""},
            {"pong": True},
            healthy_info,
            quota_ready,
            {"pong": True},
            healthy_info,
            quota_ready,
        ):
            fake_agent.queue_result(result)
        async with fake_agent.serve():
            healthy = await asyncio.to_thread(run_doctor)
            admission = await asyncio.to_thread(run_doctor)
            without_quota = await asyncio.to_thread(run_doctor)
            root_only_socket = True
            inaccessible = await asyncio.to_thread(run_doctor)
            root_only_socket = False
            with monkeypatch.context() as malformed_config:
                malformed_config.setenv("LPANEL_DB_URL", str(db_path))
                malformed_config.setattr(
                    cli, "_PANEL_CONFIG_DIR", db_path.with_name("absent")
                )
                malformed_url = await asyncio.to_thread(run_doctor)
            status_file.unlink()
            config.write_text(
                config.read_text().replace('"account.example.test"', '""')
            )
            missing_status = await asyncio.to_thread(run_doctor)
            return (
                healthy,
                admission,
                without_quota,
                inaccessible,
                malformed_url,
                missing_status,
            )

    healthy, admission, without_quota, inaccessible, malformed_url, missing_status = (
        asyncio.run(check_running_agent())
    )
    assert healthy.exit_code == 0, healthy.output
    assert "Database OK" in healthy.stdout
    assert "Agent socket OK" in healthy.stdout
    assert "Agent health OK" in healthy.stdout
    assert admission.exit_code == 1, admission.output
    assert "Agent health check failed. Mail admission" in admission.stdout
    assert "Postfix socket is not answering. Mail may be deferred." in admission.stdout
    assert "shop.example.test — WAF inactive: storage missing" in admission.stdout
    assert "Hosted nginx logs — Account quota and site traffic" in admission.stdout
    assert "/var/log/nginx/domains: untrusted" in admission.stdout
    assert (
        "Database restore quota OK. Enforced XFS project quota is configured for /var/lib/mariadb."
        in healthy.stdout
    )
    assert "Service postfix OK. postfix.service is running." in healthy.stdout
    assert "Service php8.4-fpm OK" in healthy.stdout
    assert "Account portal web OK" in healthy.stdout
    assert "Account portal API OK" in healthy.stdout
    assert "Update status OK" in healthy.stdout
    assert without_quota.exit_code == 0, without_quota.output
    assert (
        "Database restore quota warning. Database restore is unavailable because "
        "an enforced XFS project quota is unavailable on /var/lib/mariadb."
    ) in without_quota.stdout
    assert inaccessible.exit_code == 1, inaccessible.output
    assert "Agent socket check failed. Root-only agent socket" in inaccessible.stdout
    assert (
        "Database restore quota check failed. Agent returned an invalid database restore status."
        in inaccessible.stdout
    )
    assert inaccessible.stdout.count("check failed") == 2
    assert malformed_url.exit_code == 1
    for check in ("Disk space for panel database", "Database"):
        assert f"{check} check failed. LPANEL_DB_URL must be a SQLite file URL" in (
            malformed_url.stdout
        )
    assert "Update status OK" in malformed_url.stdout
    assert missing_status.exit_code == 0
    assert "The updater has not checked for updates yet." in missing_status.stdout
    assert "account portal" not in missing_status.stdout.lower()
    for role, domain in (
        ("admin", "admin.example.test"),
        ("panel", "panel.example.test"),
        ("landing", "example.test"),
        ("mail", "mail.example.test"),
        ("account portal", "account.example.test"),
    ):
        assert f"DNS {role} ({domain}) OK" in healthy.stdout
        assert f"Certificate {role} ({domain}) OK" in healthy.stdout


@pytest.mark.parametrize(
    ("panel_ip", "answers", "allow_cloudflare", "cache_state", "failure"),
    [
        ("192.0.2.2", ["::ffff:192.0.2.2"], True, "missing", None),
        ("2001:db8::2", ["2001:db8::2"], True, "missing", None),
        ("192.0.2.2", ["192.0.2.2", "2001:db8::99"], True, "valid", "2001:db8::99"),
        ("192.0.2.2", ["192.0.2.99"], True, "valid", "192.0.2.99"),
        ("(unknown)", ["192.0.2.99"], True, "valid", "valid LPANEL_PUBLIC_IP"),
        ("192.0.2.2", ["104.16.0.1", "2606:4700::1"], True, "valid", None),
        ("192.0.2.2", ["104.16.0.1"], False, "valid", "Unexpected DNS addresses"),
        ("192.0.2.2", ["104.16.0.1"], True, "missing", "cache is unavailable"),
        ("192.0.2.2", ["104.16.0.1"], True, "writable", "cache is unavailable"),
        ("192.0.2.2", ["104.16.0.1"], True, "malformed", "cache is unavailable"),
        ("192.0.2.2", ["104.16.0.1"], True, "symlink", "cache is unavailable"),
    ],
)
def test_doctor_validates_dns_destinations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    panel_ip: str,
    answers: list[str],
    allow_cloudflare: bool,
    cache_state: str,
    failure: str | None,
) -> None:
    cache = tmp_path / "cloudflare-ips.txt"
    if cache_state != "missing":
        cache.write_text("104.16.0.0/13\n2606:4700::/32\n")
    if cache_state == "writable":
        cache.chmod(0o666)
    elif cache_state == "malformed":
        cache.write_text("104.16.0.0/13\ninvalid\n2606:4700::/32\n")
    elif cache_state == "symlink":
        target = cache.rename(tmp_path / "valid-ips.txt")
        cache.symlink_to(target)
    monkeypatch.setattr(doctor, "_CLOUDFLARE_CACHE", cache)
    monkeypatch.setattr(doctor, "_CLOUDFLARE_CACHE_UID", tmp_path.stat().st_uid)

    def resolve(domain: str, port: int, *, type: int) -> list[tuple[object, ...]]:
        assert (domain, port, type) == ("example.test", 443, socket.SOCK_STREAM)
        return [
            (
                socket.AF_INET6 if ":" in ip else socket.AF_INET,
                socket.SOCK_STREAM,
                0,
                "",
                (ip, port, 0, 0) if ":" in ip else (ip, port),
            )
            for ip in answers
        ]

    monkeypatch.setattr(doctor.socket, "getaddrinfo", resolve)
    if failure is None:
        detail = doctor._dns(
            "example.test", panel_ip, allow_cloudflare=allow_cloudflare
        )
        if cache_state == "valid":
            assert "Cloudflare proxy addresses" in detail
        else:
            assert detail == panel_ip
    else:
        with pytest.raises(ValueError, match=failure):
            doctor._dns("example.test", panel_ip, allow_cloudflare=allow_cloudflare)


def test_doctor_accepts_local_ipv6_for_dual_stack_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def resolve(*args: object, **kwargs: object) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.0.2.2", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("2001:db8::2", 443, 0, 0)),
        ]

    def run(*argv: str) -> str:
        assert argv == (
            "/usr/sbin/ip",
            "-j",
            "-6",
            "address",
            "show",
            "scope",
            "global",
        )
        return '[{"addr_info":[{"local":"2001:db8::2"}]}]'

    monkeypatch.setattr(doctor.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(doctor, "_run", run)
    assert doctor._dns("example.test", "192.0.2.2", allow_cloudflare=False) == (
        "192.0.2.2, 2001:db8::2"
    )


def test_doctor_distinguishes_manual_rollback_from_interrupted_updates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "update-status.json"
    monkeypatch.setattr(system, "UPDATE_STATUS_FILE", path)
    monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
    monkeypatch.setattr(system, "updater_running", lambda: False)
    assert "has not checked for updates yet" in doctor._update_status()
    status = {
        "state": "rolled_back",
        "message": "rolled back to 1.0.0",
        "current": "1.0.0",
        "latest": "",
        "channel": "stable",
        "auto_update": True,
        "checked_at": "2026-12-01T00:00:00Z",
    }
    path.write_text(json.dumps(status))
    assert "Manual rollback completed" in doctor._update_status()
    path.write_text(
        json.dumps({**status, "message": "update failed and was rolled back"})
    )
    with pytest.raises(ValueError, match="rolled_back"):
        doctor._update_status()
    path.write_text(json.dumps({**status, "state": "updating"}))
    with pytest.raises(ValueError, match="updater stopped"):
        doctor._update_status()
    path.write_text("{unreadable")
    with pytest.raises(ValueError, match="unreadable"):
        doctor._update_status()


@pytest.mark.parametrize("status", ["200 OK", "301 Moved Permanently"])
def test_doctor_checks_portal_terms_through_nginx(
    monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    requests: list[bytes] = []
    response = (
        f"HTTP/1.1 {status}\r\n"
        "Location: https://author.example.test/\r\nContent-Length: 0\r\n\r\n"
    ).encode("ascii")

    @contextmanager
    def tls(domain: str) -> Iterator[SimpleNamespace]:
        assert domain == "account.example.test"
        yield SimpleNamespace(
            sendall=requests.append, makefile=lambda mode: BytesIO(response)
        )

    monkeypatch.setattr(doctor, "_origin_tls", tls)
    settings = Settings(account_portal_domain="account.example.test")
    probe = dict(doctor._checks(settings))["Account portal web"]
    if status == "200 OK":
        assert probe() == "Portal returned HTTP 200."
    else:
        with pytest.raises(ValueError, match="Portal returned HTTP 301"):
            probe()
    expected_request = (
        b"GET /terms HTTP/1.1\r\n"
        b"Host: account.example.test\r\nConnection: close\r\n\r\n"
    )
    assert requests == [expected_request]


@pytest.mark.parametrize(
    ("status", "body", "failure"),
    [
        ("200 OK", b'{"status":"ok"}', None),
        ("502 Bad Gateway", b"", "HTTP 502"),
        ("503 Service Unavailable", b'{"status":"unavailable"}', "HTTP 503"),
        ("302 Found", b"", "HTTP 302"),
        ("200 OK", b"<html>Account portal</html>", "invalid health response"),
        ("200 OK", b'{"status":"unavailable"}', "did not report a healthy status"),
    ],
)
def test_doctor_checks_portal_api_through_nginx(
    monkeypatch: pytest.MonkeyPatch, status: str, body: bytes, failure: str | None
) -> None:
    def sendall(request: bytes) -> None:
        assert request == (
            b"GET /api/health HTTP/1.1\r\n"
            b"Host: account.example.test\r\nConnection: close\r\n\r\n"
        )

    @contextmanager
    def tls(domain: str) -> Iterator[SimpleNamespace]:
        assert domain == "account.example.test"
        response = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n\r\n"
        yield SimpleNamespace(
            sendall=sendall,
            makefile=lambda mode: BytesIO(response.encode("ascii") + body),
        )

    monkeypatch.setattr(doctor, "_origin_tls", tls)
    if failure is None:
        assert doctor._account_portal("account.example.test", "/api/health") == (
            "Portal returned HTTP 200."
        )
    else:
        with pytest.raises(ValueError, match=failure):
            doctor._account_portal("account.example.test", "/api/health")


@pytest.mark.parametrize(
    ("name", "expires_in_days", "failure"),
    [
        ("*.example.test", 7, None),
        ("panel.example.test", -1, "expired"),
        ("mail.example.test", 7, "does not cover"),
    ],
)
def test_doctor_checks_served_certificate(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    expires_in_days: int,
    failure: str | None,
) -> None:
    now = datetime.now(UTC)
    key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    expiry = (now + timedelta(days=expires_in_days)).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(expiry)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
        .sign(key, algorithm=None)
    )

    @contextmanager
    def tls(domain: str) -> Iterator[SimpleNamespace]:
        assert domain == "panel.example.test"
        yield SimpleNamespace(
            getpeercert=lambda *, binary_form: cert.public_bytes(Encoding.DER)
        )

    monkeypatch.setattr(doctor, "_origin_tls", tls)
    if failure:
        with pytest.raises(ValueError, match=failure):
            doctor._certificate("panel.example.test")
    else:
        assert expiry.isoformat() in doctor._certificate("panel.example.test")


def test_cli_lists_and_disables_users(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_url = f"sqlite:///{db_path}"
    db.migrate(db_url)
    engine = db.create_db_engine(db_url)
    with Session(engine) as session, session.begin():
        admin = User(
            username="admin", name="Admin", password_hash="private", role="admin"
        )
        client = User(
            email="client@example.test",
            name="Client",
            password_hash="private",
            role="client",
        )
        session.add_all([admin, client])
        session.flush()
        admin_id, client_id = admin.id, client.id
        for user in (admin, client):
            session.add(
                LoginSession(
                    user_id=user.id,
                    token_hash=str(user.id),
                    csrf_token="token",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )

    stale_db = db_path.with_name("stale.sqlite3")
    with (
        closing(sqlite3.connect(db_path)) as live,
        closing(sqlite3.connect(stale_db)) as stale,
    ):
        live.backup(stale)
    stale_url = f"sqlite:///{stale_db}"
    config_dir = db_path.with_name("etc-lpanel")
    config_dir.mkdir()
    config = config_dir / "lpanel.conf"
    secrets = config_dir / "secrets.env"
    config.write_text(f'LPANEL_DB_URL="{stale_url}"\n')
    secrets.write_text(f'LPANEL_DB_URL="{db_url}"\n')
    monkeypatch.setenv("LPANEL_DB_URL", stale_url)

    listed = runner.invoke(cli.app, ["user", "list"])
    assert listed.exit_code == 0, listed.output
    assert "private" not in listed.stdout and "password_hash" not in listed.stdout
    users = [json.loads(line) for line in listed.stdout.splitlines()]
    assert [(user["id"], user["role"], user["status"]) for user in users] == [
        (admin_id, "admin", "active"),
        (client_id, "client", "active"),
    ]

    for _ in range(2):
        disabled = runner.invoke(cli.app, ["user", "disable", str(client_id)])
        assert disabled.exit_code == 0, disabled.output
    missing = runner.invoke(cli.app, ["user", "disable", "1000"])
    assert missing.exit_code == 1
    assert "User not found" in missing.stderr

    with Session(engine) as session:
        assert session.get(User, admin_id).status == "active"
        assert session.get(User, client_id).status == "disabled"
        assert session.scalars(select(LoginSession.user_id)).all() == [admin_id]
        audit = session.scalars(select(AuditLog)).one()
        assert (audit.action, audit.target, audit.user_id, audit.ip) == (
            "user.disable",
            f"user:{client_id}",
            None,
            None,
        )
    with Session(db.create_db_engine(stale_url)) as session:
        assert session.get(User, client_id).status == "active"
        assert session.scalars(select(LoginSession.user_id)).all() == [
            admin_id,
            client_id,
        ]
        assert session.scalars(select(AuditLog)).all() == []


def test_cli_deletes_users_and_protects_the_last_active_administrator(
    db_path: Path,
) -> None:
    db_url = f"sqlite:///{db_path}"
    db.migrate(db_url)
    engine = db.create_db_engine(db_url)
    with Session(engine) as session, session.begin():
        session.add_all(
            [
                User(
                    id=1,
                    username="admin",
                    name="Admin",
                    role="admin",
                    password_hash="unused",
                ),
                User(
                    id=2,
                    username="disabled",
                    name="Disabled",
                    role="admin",
                    password_hash="unused",
                    status="disabled",
                ),
            ]
        )

    protected = runner.invoke(cli.app, ["user", "delete", "1"])
    assert protected.exit_code == 1
    assert "last active administrator" in protected.stderr
    deleted = runner.invoke(cli.app, ["user", "delete", "2"])
    assert deleted.exit_code == 0, deleted.output
    with Session(engine) as session:
        assert session.get(User, 2) is None
        entry = session.scalars(select(AuditLog)).one()
        assert (entry.action, entry.target, entry.user_id) == (
            "user.deleted",
            "user:2",
            None,
        )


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


def test_host_configuration_cli_passes_secrets_through_input_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []

    class Agent:
        async def call(self, op: str, params: dict[str, object]) -> dict[str, object]:
            calls.append((op, params))
            if op == "license.replace_key":
                return {"outcome": "replaced", "state": "active"}
            return {
                "enabled": True,
                "username": "relay",
                "host": "smtp.example.test",
                "port": 587,
                "unmanaged_relay_detected": False,
                "password_set": True,
            }

    monkeypatch.setattr(cli, "_host_config_agent", Agent)
    secret = "test-smtp-password"
    args = [
        "mail",
        "relay",
        "set",
        "--host",
        "smtp.example.test",
        "--username",
        "relay",
        "--password-file",
    ]
    result = runner.invoke(cli.app, [*args, "-"], input=secret + "\n")
    assert result.exit_code == 0 and secret not in result.output
    assert calls[-1][1]["password"] == secret

    unsafe_file = tmp_path / "unsafe"
    unsafe_file.write_text(secret)
    unsafe_file.chmod(0o644)
    result = runner.invoke(cli.app, [*args, str(unsafe_file)])
    assert result.exit_code == 1 and secret not in result.output
    assert len(calls) == 1

    key = "LPK-01234-56789-ABCDE-FGHJS"
    result = runner.invoke(cli.app, ["license", "replace-key"], input=key + "\n")
    assert (
        result.exit_code == 0 and "active" in result.output and key not in result.output
    )
    assert calls[-1] == ("license.replace_key", {"key": key + "\n"})


def test_dns_cli_uses_the_panel_job_and_refuses_to_guess(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lpanel.services import dns_setup, jobs

    monkeypatch.setenv("LPANEL_PUBLIC_IP", "180.191.125.148")
    monkeypatch.setenv("LPANEL_PANEL_DOMAIN", "panel.example.net")
    assert runner.invoke(cli.app, ["db", "migrate"]).exit_code == 0
    engine = db.create_db_engine(f"sqlite:///{db_path}")
    changes = []

    def finish_queued_job(_seconds: float) -> None:
        job = jobs.claim_next_job(engine, include_kind=dns_setup.KIND)
        assert job is not None
        changes.append(job.params)
        jobs.finish_job(
            engine, job.id, jobs.JobOutcome(result={"listen_ip": "100.0.0.9"})
        )

    monkeypatch.setattr(cli, "sleep", finish_queued_job)
    result = runner.invoke(cli.app, ["dns", "enable"])
    assert result.exit_code == 0, result.output
    assert "ns1.example.net ns2.example.net" in result.stdout
    assert "DNS-only A records" in result.stdout
    guidance = "Listening on 100.0.0.9 (public 180.191.125.148) - forward UDP/TCP 53 on your router"
    assert "pointing to 180.191.125.148" in result.stdout
    assert guidance in result.stdout
    monkeypatch.setattr(
        dns_setup,
        "status",
        lambda *_args: dns_setup.DnsSetupStatus(
            enabled=True,
            nameservers=[],
            public_ip="180.191.125.148",
            powerdns=dns_setup.PowerDnsStatus(
                active=True, ping=True, paths_secure=True, listen_ip="100.0.0.9"
            ),
            pending_job_id=None,
            configuration_error=None,
        ),
    )
    status = runner.invoke(cli.app, ["dns", "status"])
    assert status.exit_code == 0 and guidance in status.stdout
    disabled = runner.invoke(cli.app, ["dns", "disable"])
    assert disabled.exit_code == 0, disabled.output
    assert "Published zones continue serving" in disabled.stdout
    monkeypatch.setenv("LPANEL_PANEL_DOMAIN", "example.net")
    missing = runner.invoke(cli.app, ["dns", "enable"])
    assert missing.exit_code != 0 and "Specify --nameservers" in missing.output
    explicit = runner.invoke(
        cli.app, ["dns", "enable", "--nameservers", "NS1.Other.NET. ns2.other.net"]
    )
    assert explicit.exit_code == 0, explicit.output
    assert changes == [
        {"action": "enable", "nameservers": ["ns1.example.net", "ns2.example.net"]},
        {"action": "disable"},
        {"action": "enable", "nameservers": ["ns1.other.net", "ns2.other.net"]},
    ]
    engine.dispose()
