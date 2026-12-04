import asyncio
import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import FakeAgent
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from lpanel import cli, db
from lpanel.agent import AgentClient
from lpanel.models import Account, AuditLog, Database, Job, Plan, Site, User
from lpanel.services import jobs, ssl

PLAN_ADD = [
    "plan",
    "add",
    "--slug",
    "starter",
    "--name",
    "Starter",
    "--price-cents",
    "400",
    "--currency",
    "USD",
    "--period",
    "monthly",
    "--disk-mb",
    "512",
    "--bandwidth-gb",
    "10",
    "--max-sites",
    "2",
    "--max-databases",
    "3",
    "--feature",
    "TLS",
    "--feature",
    "Support",
    "--public",
]
ACCOUNT_ADD = [
    "account",
    "add",
    "--username",
    "tenant",
    "--owner-user-id",
    "1",
    "--plan-id",
    "1",
]
SITE_ADD = [
    "site",
    "add",
    "--account-id",
    "1",
    "--domain",
    "bücher.example",
    "--php-version",
    "8.3",
    "--alias",
    "www.bücher.example",
]
DB_ADD = [
    "db",
    "add",
    "--account-id",
    "1",
    "--name",
    "tenant_data",
    "--db-user",
    "tenant_login",
]
PANEL_DB_NAME = "${PANEL_STATE}.db"

runner = CliRunner()


@pytest.fixture
def engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_agent: FakeAgent
) -> Iterator[Engine]:
    url = f"sqlite:///{tmp_path / PANEL_DB_NAME}"
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path / "etc-lpanel")
    monkeypatch.setenv("LPANEL_DB_URL", url)
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(fake_agent.socket_path))
    monkeypatch.setenv("LPANEL_SECRET_KEY", "test-panel-secret")
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "1")
    monkeypatch.setenv("LPANEL_LICENSE_TOKEN_FILE", str(tmp_path / "missing.token"))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    db.migrate(url)
    previous = os.umask(0o077)
    try:
        yield db.create_db_engine(url)
    finally:
        os.umask(previous)


@pytest.fixture
def plan(engine: Engine) -> None:
    with Session(engine) as session, session.begin():
        session.add(
            User(
                id=1,
                email="client@example.test",
                name="Client",
                role="client",
                password_hash="unused",
            )
        )
    result = runner.invoke(cli.app, PLAN_ADD)
    assert result.exit_code == 0, result.output


@pytest.fixture
def account(plan: None, engine: Engine) -> None:
    with Session(engine) as session, session.begin():
        session.add(Account(id=1, username="tenant", owner_user_id=1, plan_id=1))


def test_plan_commands(plan: None, engine: Engine, fake_agent: FakeAgent) -> None:
    listed = runner.invoke(cli.app, ["plan", "list"])
    assert listed.exit_code == 0, listed.output
    assert listed.stdout == "1\tstarter\tStarter\n"
    with Session(engine) as session, session.begin():
        session.get_one(Plan, 1).name = "Starter\tPlus\nSecond line\r\\literal"
    escaped = runner.invoke(cli.app, ["plan", "list"])
    assert escaped.exit_code == 0, escaped.output
    assert escaped.stdout == "1\tstarter\tStarter\\tPlus\\nSecond line\\r\\\\literal\n"
    duplicate = runner.invoke(cli.app, PLAN_ADD)
    assert duplicate.exit_code == 1
    assert "slug already exists" in duplicate.stderr
    with Session(engine) as session:
        stored = session.get_one(Plan, 1)
        assert (stored.price_cents, stored.features, stored.is_public) == (
            400,
            ["TLS", "Support"],
            True,
        )
        record = session.scalars(select(AuditLog)).one()
        assert (record.action, record.user_id, record.ip) == ("plan.create", None, None)
    assert fake_agent.calls == []


def test_account_commands(
    plan: None, engine: Engine, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_agent.queue_result(
        {
            "user": "tenant",
            "home": "/home/tenant",
            "disk_mb": 512,
            "quota_enforced": False,
        }
    )
    fake_agent.queue_result({"user": "tenant", "suspended": True})
    fake_agent.queue_result({"user": "tenant", "deleted": True})

    async def run() -> None:
        async with fake_agent.serve():
            created = await asyncio.to_thread(runner.invoke, cli.app, ACCOUNT_ADD)
            assert created.exit_code == 0, created.output
            monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
            suspended = await asyncio.to_thread(
                runner.invoke, cli.app, ["account", "suspend", "1"]
            )
            assert suspended.exit_code == 0, suspended.output
            listed = await asyncio.to_thread(
                runner.invoke, cli.app, ["account", "list"]
            )
            assert listed.exit_code == 0, listed.output
            assert listed.stdout == "1\ttenant\tsuspended\n"
            deleted = await asyncio.to_thread(
                runner.invoke, cli.app, ["account", "delete", "1"]
            )
            assert deleted.exit_code == 0, deleted.output

    asyncio.run(run())
    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("account.create", {"user": "tenant", "disk_mb": 512}),
        ("account.suspend", {"user": "tenant"}),
        ("account.delete", {"user": "tenant"}),
    ]
    with Session(engine) as session:
        assert session.get(Account, 1) is None
        records = session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [record.action for record in records] == [
            "plan.create",
            "account.create_requested",
            "account.create",
            "account.suspend_requested",
            "account.suspend",
            "account.delete_requested",
            "account.delete",
        ]
        assert all(record.user_id is None and record.ip is None for record in records)


@pytest.mark.parametrize("explicit_php", [True, False])
def test_site_and_ssl_issue_commands(
    account: None,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    explicit_php: bool,
) -> None:
    version = "8.3" if explicit_php else "8.4"
    args = SITE_ADD.copy()
    if not explicit_php:
        option = args.index("--php-version")
        del args[option : option + 2]
        fake_agent.queue_result({"php": version})
    fake_agent.queue_result(
        {"docroot": "/home/tenant/web/xn--bcher-kva.example/public_html"}
    )
    fake_agent.queue_result(None)
    fake_agent.queue_result({"expires_at": "2099-06-15T12:34:56Z"})
    fake_agent.queue_result({"deleted": True})

    async def run() -> None:
        async with fake_agent.serve():
            created = await asyncio.to_thread(runner.invoke, cli.app, args)
            assert created.exit_code == 0, created.output
            listed = await asyncio.to_thread(runner.invoke, cli.app, ["site", "list"])
            assert listed.exit_code == 0, listed.output
            assert listed.stdout == f"1\txn--bcher-kva.example\t1\t{version}\n"
            for _ in range(2):
                queued = await asyncio.to_thread(
                    runner.invoke, cli.app, ["ssl", "issue", "1"]
                )
                assert queued.exit_code == 0, queued.output
                assert queued.stdout == "Certificate issuance queued as job 1.\n"
            job = jobs.claim_next_job(engine)
            assert job is not None
            result = await ssl.issue(AgentClient(fake_agent.socket_path), engine, job)
            jobs.finish_job(engine, job.id, result)
            with Session(engine) as session:
                assert session.get_one(Job, 1).status == "ok"
                assert session.get_one(Site, 1).ssl_enabled
            monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
            deleted = await asyncio.to_thread(
                runner.invoke, cli.app, ["site", "delete", "1"]
            )
            assert deleted.exit_code == 0, deleted.output

    asyncio.run(run())
    assert [call["op"] for call in fake_agent.calls] == [
        *([] if explicit_php else ["site.php_pool"]),
        "site.create",
        "ssl.prepare_issue",
        "ssl.issue",
        "site.delete",
    ]
    created = next(
        call["params"] for call in fake_agent.calls if call["op"] == "site.create"
    )
    assert created["aliases"] == ["www.xn--bcher-kva.example"]
    assert created["php"] == version
    with Session(engine) as session:
        assert session.get(Site, 1) is None
        assert (
            session.scalar(select(func.count()).where(AuditLog.action == "job.enqueue"))
            == 1
        )


@pytest.mark.parametrize("supplied", [None, "database-stdin-password"])
def test_database_commands(
    account: None,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    supplied: str | None,
) -> None:
    fake_agent.queue_result({"name": "tenant_data", "db_user": "tenant_login"})
    fake_agent.queue_result({"deleted": True})

    async def run() -> str:
        async with fake_agent.serve():
            args = [*DB_ADD, "--password-stdin"] if supplied else DB_ADD
            created = await asyncio.to_thread(
                runner.invoke,
                cli.app,
                args,
                input=f"{supplied}\n" if supplied else None,
            )
            assert created.exit_code == 0, created.output
            listed = await asyncio.to_thread(runner.invoke, cli.app, ["db", "list"])
            assert listed.exit_code == 0, listed.output
            assert listed.stdout == "1\ttenant_data\ttenant_login\t1\n"
            monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
            deleted = await asyncio.to_thread(
                runner.invoke, cli.app, ["db", "delete", "1"]
            )
            assert deleted.exit_code == 0, deleted.output
            return created.stdout

    output = asyncio.run(run())
    assert [call["op"] for call in fake_agent.calls] == ["db.create", "db.delete"]
    password = fake_agent.calls[0]["params"]["password"]
    assert isinstance(password, str)
    if supplied is None:
        assert len(password) == 64
        assert f"Password: {password}\n" in output
    else:
        assert password == supplied
        assert supplied not in output
    with Session(engine) as session:
        assert session.get(Database, 1) is None
        assert all(
            password not in str(record.details)
            for record in session.scalars(select(AuditLog))
        )


@pytest.mark.parametrize(
    ("domain", "aliases", "pending"),
    [
        ("author.example.test", [], None),
        ("Hosted.Author.Example.Test", [], None),
        ("tenant.example.test", ["alias.author.example.test"], None),
        (
            "tenant.example.test",
            ["current.example.test"],
            {"action": "set_aliases", "aliases": ["pending.author.example.test"]},
        ),
        ("tenant.example.test", ["*.deeper.author.example.test"], None),
    ],
)
def test_author_reservation_cli_checks_existing_names(
    account: None,
    engine: Engine,
    fake_agent: FakeAgent,
    domain: str,
    aliases: list[str],
    pending: dict[str, object] | None,
) -> None:
    with Session(engine) as session, session.begin():
        session.get_one(Account, 1).status = "suspended"
        session.add(
            Site(
                account_id=1,
                domain=domain,
                aliases=aliases,
                pending_operation=pending,
                php_version="8.3",
            )
        )
    cmd = ["site", "check-author-domain"]
    conflict = runner.invoke(cli.app, [*cmd, "author.example.test"])
    assert conflict.exit_code == 1, conflict.output
    assert f"existing name on hosted site {domain}" in conflict.stderr
    available = runner.invoke(cli.app, [*cmd, "unrelated.example.test"])
    assert available.exit_code == 0, available.output
    assert fake_agent.calls == []


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("installed", [False, True])
def test_rebuild_uses_panel_state(
    account: None,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    dry_run: bool,
    installed: bool,
) -> None:
    with Session(engine) as session, session.begin():
        session.add(
            Site(
                id=1, account_id=1, domain="example.test", php_version="8.3", aliases=[]
            )
        )
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
    if installed:
        old_url = f"sqlite:///{tmp_path / 'old.db'}"
        db.migrate(old_url)
        monkeypatch.setenv("PANEL_STATE", "old")
        monkeypatch.setenv("LPANEL_DB_URL", old_url)
        monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(tmp_path / "other.sock"))
        monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path)
        (tmp_path / "lpanel.conf").write_text(
            f'LPANEL_DB_URL="{old_url}"\n'
            f'LPANEL_AGENT_SOCKET="{fake_agent.socket_path}"\n',
            encoding="utf-8",
        )
        (tmp_path / "secrets.env").write_text(
            f"LPANEL_DB_URL='sqlite:///{tmp_path / PANEL_DB_NAME}'\n",
            encoding="utf-8",
        )
    changes = {
        "create": [
            "/etc/nginx/lpanel/sites/example.test.conf",
            "/etc/php/8.3/fpm/pool.d/lp-tenant.conf",
        ],
        "change": [],
        "delete": [],
        "unmanaged": [],
    }
    fake_agent.queue_result(changes)
    if not dry_run:
        fake_agent.queue_result({"user": "tenant", "max_user_connections": 20})

    async def run() -> None:
        async with fake_agent.serve():
            args = ["rebuild", "--dry-run"] if dry_run else ["rebuild"]
            result = await asyncio.to_thread(runner.invoke, cli.app, args)
            assert result.exit_code == 0, result.output
            assert json.loads(result.stdout) == changes

    asyncio.run(run())
    assert [call["op"] for call in fake_agent.calls] == (
        ["system.rebuild"] if dry_run else ["system.rebuild", "db.set_connection_limit"]
    )
    call = fake_agent.calls[0]
    assert call["op"] == "system.rebuild"
    params = call["params"].copy()
    if not dry_run:
        assert isinstance(params.pop("dispatch_deadline_ns"), int)
    assert params == {
        "accounts": [{"user": "tenant", "suspended": False}],
        "sites": [
            {"user": "tenant", "domain": "example.test", "php": "8.3", "aliases": []}
        ],
        "dry_run": dry_run,
    }
    with Session(engine) as session:
        record = session.scalars(
            select(AuditLog).where(AuditLog.action == "system.rebuild")
        ).one()
        assert (record.user_id, record.ip, record.details) == (
            None,
            None,
            {"dry_run": dry_run},
        )


@pytest.mark.parametrize(
    "secrets",
    [
        None,
        b"LPANEL_DB_URL='unterminated\n",
        b"LPANEL_DB_URL=sqlite:///relative.db\n",
        b"LPANEL_DB_URL=sqlite:////panel.db\0ignored\n",
        b"lpanel_db_url=sqlite:////other.db\n",
        b"# comment followed by an ambiguous continuation\\\nLPANEL_DB_URL=\n",
    ],
)
def test_rebuild_rejects_unsafe_installed_settings(
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    secrets: bytes | None,
) -> None:
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path)
    (tmp_path / "lpanel.conf").write_text(
        f"LPANEL_DB_URL='sqlite:///{tmp_path / PANEL_DB_NAME}'\n",
        encoding="utf-8",
    )
    if secrets is not None:
        (tmp_path / "secrets.env").write_bytes(secrets)

    result = runner.invoke(cli.app, ["rebuild"])

    assert result.exit_code == 1, result.output
    assert result.stderr == "Could not load the panel configuration.\n"
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(AuditLog)) == 0
    assert fake_agent.calls == []


@pytest.mark.parametrize(
    "args",
    [
        ["admin", "create", "--username", "admin", "--password-stdin"],
        PLAN_ADD,
        ACCOUNT_ADD,
        SITE_ADD,
        DB_ADD,
        ["ssl", "issue", "1"],
    ],
)
def test_license_restriction_blocks_provisioning(
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
) -> None:
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 1, result.output
    assert result.stderr.startswith("license_restricted: ")
    assert fake_agent.calls == []
    with Session(engine) as session:
        for model in (User, Plan, Account, Site, Database, Job, AuditLog):
            assert session.scalar(select(func.count()).select_from(model)) == 0
