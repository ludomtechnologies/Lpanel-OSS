import asyncio
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from conftest import AgentCall, FakeAgent
from httpx2 import ASGITransport, AsyncClient
from pydantic import JsonValue
from sqlalchemy import Engine, event, select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import (
    create_db_engine,
    migrate,
    migration_config,
    migration_transaction,
    write_transaction,
)
from lpanel.main import create_app
from lpanel.models import (
    Account,
    AuditLog,
    Certificate,
    Job,
    Plan,
    Site,
    SiteDomainAssignment,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, sites, ssl

SITES = "/api/admin/sites"
SITE = {"account_id": 1, "domain": "BÜCHER。EXAMPLE", "php_version": "8.3"}
ADMIN_HEADERS = {
    "Cookie": f"{SESSION_COOKIE}=admin-token; {CSRF_COOKIE}=admin-csrf",
    CSRF_HEADER: "admin-csrf",
}
CLIENT_HEADERS = {
    "Cookie": f"{SESSION_COOKIE}=client-token; {CSRF_COOKIE}=client-csrf",
    CSRF_HEADER: "client-csrf",
}


@pytest.fixture
def settings(tmp_path: Path, fake_agent: FakeAgent) -> Settings:
    return Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        agent_socket=fake_agent.socket_path,
        license_dev="1",
        license_token_file=tmp_path / "license.token",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        mail_host="mail.example.test",
        landing_domain="store.example.test",
        account_portal_domain="account.example.test",
    )


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    migrate(settings.db_url)
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        db.add_all(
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
                    email="client@example.test",
                    name="Client",
                    role="client",
                    password_hash="unused",
                ),
                User(
                    id=3,
                    email="other@example.test",
                    name="Other",
                    role="client",
                    password_hash="unused",
                ),
                Plan(
                    id=1,
                    slug="starter",
                    name="Starter",
                    description="",
                    price_cents=0,
                    currency="USD",
                    period="monthly",
                    disk_mb=512,
                    bandwidth_gb=1,
                    max_sites=1,
                    max_databases=1,
                ),
            ]
        )
        db.flush()
        db.add_all(
            [
                Account(id=1, owner_user_id=2, plan_id=1, username="tenant"),
                Account(id=2, owner_user_id=3, plan_id=1, username="other"),
            ]
        )
        for user_id, role in [(1, "admin"), (2, "client")]:
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=auth.token_hash(f"{role}-token"),
                    csrf_token=f"{role}-csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )
    yield engine
    engine.dispose()


@asynccontextmanager
async def browser(
    settings: Settings, *, agent_timeout: float = 35.0
) -> AsyncIterator[AsyncClient]:
    app = create_app(settings)
    app.state.agent.timeout = agent_timeout
    async with AsyncClient(
        transport=ASGITransport(app=app, client=("192.0.2.1", 50000)),
        base_url=f"https://{settings.admin_domain}",
        headers=ADMIN_HEADERS,
    ) as client:
        yield client


@pytest.fixture
def expire_dispatch(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    now = 1
    monkeypatch.setattr(sites, "monotonic_ns", lambda: now)

    def advance() -> None:
        nonlocal now
        now += 36_000_000_000

    return advance


def mutation_params(call: AgentCall) -> dict[str, JsonValue]:
    params = call["params"].copy()
    assert isinstance(params.pop("dispatch_deadline_ns"), int)
    return params


def test_restricted_license_blocks_sites_creation(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    settings.license_dev = "0"

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(SITES, json=SITE)
            assert response.status_code == 402
            assert response.json()["code"] == "license_restricted"

    asyncio.run(exercise())
    assert fake_agent.calls == []


def test_site_lifecycle(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    fake_agent.queue_result(
        {"docroot": "/home/tenant/web/xn--bcher-kva.example/public_html"}
    )
    fake_agent.queue_result({"aliases": ["www.xn--bcher-kva.example"]})
    fake_agent.queue_result({"php": "8.4"})
    fake_agent.queue_result({"aliases": []})
    fake_agent.queue_result({"deleted": True})
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                Site(id=10, account_id=1, domain="sibling.example", php_version="8.3"),
                Site(id=11, account_id=2, domain="other.example", php_version="8.3"),
            ]
        )

    async def exercise() -> int:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(SITES, json=SITE)
            assert response.status_code == 201, response.text
            site = response.json()
            site_id = site["id"]
            path = f"{SITES}/{site_id}"
            assert site["domain"] == "xn--bcher-kva.example"
            assert site["aliases"] == []
            assert site["pending_action"] is None
            assert (await client.get(path)).json() == site
            assert [row["id"] for row in (await client.get(SITES)).json()] == [
                10,
                11,
                site_id,
            ]

            response = await client.patch(
                f"{path}/aliases", json={"aliases": ["WWW.Bücher.example"]}
            )
            assert response.status_code == 200, response.text
            assert response.json()["aliases"] == ["www.xn--bcher-kva.example"]
            response = await client.patch(f"{path}/php", json={"php_version": "8.4"})
            assert response.status_code == 200, response.text
            assert response.json()["php_version"] == "8.4"
            assert (await client.get(f"{SITES}/10")).json()["php_version"] == "8.4"
            assert (await client.get(f"{SITES}/11")).json()["php_version"] == "8.3"
            response = await client.patch(f"{path}/aliases", json={"aliases": []})
            assert response.json()["aliases"] == []

            with Session(engine) as db, db.begin():
                db.add(Certificate(site_id=site_id, expires_at=datetime(2030, 1, 1)))
            response = await client.delete(path)
            assert response.status_code == 204, response.text
            assert response.content == b""
            assert (await client.get(path)).status_code == 404
            assert (await client.delete(path)).status_code == 404
            return site_id

    site_id = asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "site.create",
        "site.set_aliases",
        "site.set_php",
        "site.set_aliases",
        "site.delete",
    ]
    create, aliases, php, clear, delete = [
        mutation_params(call) for call in fake_agent.calls
    ]
    assert create == {
        "user": "tenant",
        "domain": "xn--bcher-kva.example",
        "aliases": [],
        "php": "8.3",
        "request_id": create["request_id"],
    }
    assert isinstance(create["request_id"], str) and len(create["request_id"]) == 32
    assert aliases == {**delete, "aliases": ["www.xn--bcher-kva.example"]}
    assert php == {**delete, "php": "8.4"}
    assert clear == {**delete, "aliases": [], "allow_reissue": False}
    assert delete == {"user": "tenant", "domain": "xn--bcher-kva.example"}
    with Session(engine) as db:
        assert db.get(Site, site_id) is None
        assert db.scalar(select(Certificate)) is None
        records = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [log.action for log in records] == [
            action
            for call in fake_agent.calls
            for action in (f"{call['op']}_requested", call["op"])
        ]
        assert all(
            (log.target, log.user_id, log.ip) == (f"site:{site_id}", 1, "192.0.2.1")
            for log in records
        )


def test_namespace_and_account_preflight(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            Site(
                id=1,
                account_id=2,
                domain="Bücher.example",
                aliases=["old.example", "*.legacy.example", "legacy.prefix.*"],
                php_version="8.3",
            )
        )
        db.add(Site(id=2, account_id=1, domain="owned.example", php_version="8.3"))

    async def exercise() -> None:
        async with browser(settings) as client:
            for domain in (
                "ADMIN.EXAMPLE.TEST",
                "panel.example.test",
                "mail.example.test",
                "store.example.test",
                "WWW。STORE.EXAMPLE.TEST",
                "account.example.test",
                "deep.sub.admin.example.test",
                "shop.panel.example.test",
                "shop.mail.example.test",
                "shop.store.example.test",
                "shop.account.example.test",
                "127.1",
                "example.com.",
                "../example.com",
                "*.a.example",
            ):
                assert (
                    await client.post(SITES, json={**SITE, "domain": domain})
                ).status_code == 422
                assert (
                    await client.patch(f"{SITES}/2/aliases", json={"aliases": [domain]})
                ).status_code == 422
            for domain in (
                "xn--bcher-kva.example",
                "OLD.EXAMPLE",
                "sub.old.example",
                "x.legacy.example",
                "legacy.prefix.example",
            ):
                assert (
                    await client.post(SITES, json={**SITE, "domain": domain})
                ).status_code == 409
                assert (
                    await client.patch(f"{SITES}/2/aliases", json={"aliases": [domain]})
                ).status_code == 409
            assert (
                await client.post(
                    SITES, json={**SITE, "domain": "example", "account_id": 999}
                )
            ).status_code == 422
            assert (
                await client.post(SITES, json={**SITE, "account_id": 999})
            ).status_code == 404
            assert (
                await client.post(
                    SITES, json={**SITE, "domain": "new.example", "php_version": "8.4"}
                )
            ).status_code == 409
            assert (
                await client.patch(
                    f"{SITES}/2/aliases", json={"aliases": ["OWNED.example"]}
                )
            ).status_code == 422
            with Session(engine) as db, db.begin():
                account = db.get(Account, 1)
                assert account is not None
                account.deletion_pending = True
            assert (
                await client.post(SITES, json={**SITE, "domain": "new.example"})
            ).status_code == 409
            assert (await client.delete(f"{SITES}/2")).status_code == 409

    asyncio.run(exercise())
    assert fake_agent.calls == []


def test_interrupted_operations_keep_reservations_and_retry(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    expire_dispatch: Callable[[], None],
) -> None:
    fake_agent.queue_response(b"bad create reply\n")
    fake_agent.queue_result(
        {"docroot": "/home/tenant/web/xn--bcher-kva.example/public_html"}
    )
    fake_agent.queue_response(b"bad alias reply\n")
    fake_agent.queue_result({"aliases": ["new.example"]})
    fake_agent.queue_response(b"bad delete reply\n")
    fake_agent.queue_error("not_found", "hosted site not found")

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            assert (await client.post(SITES, json=SITE)).status_code == 502
            rows = (await client.get(SITES)).json()
            assert len(rows) == 1 and rows[0]["pending_action"] == "create"
            assert (
                await client.post(SITES, json={**SITE, "account_id": 2})
            ).status_code == 409
            assert (await client.delete("/api/admin/accounts/1")).status_code == 409
            assert (await client.post(SITES, json=SITE)).status_code == 409
            assert (
                await client.post(f"{SITES}/{rows[0]['id']}/reconcile")
            ).status_code == 409

        expire_dispatch()
        async with fake_agent.serve(), browser(settings) as client:
            created = await client.post(SITES, json=SITE)
            assert created.status_code == 201, created.text
            assert created.json()["id"] == rows[0]["id"]
            path = f"{SITES}/{rows[0]['id']}"
            aliases = {"aliases": ["new.example"]}
            assert (
                await client.patch(f"{path}/aliases", json=aliases)
            ).status_code == 502
            assert (
                await client.post(
                    SITES, json={**SITE, "account_id": 2, "domain": "sub.new.example"}
                )
            ).status_code == 409
            assert (await client.get(path)).json()["aliases"] == []
            assert (
                await client.patch(f"{path}/php", json={"php_version": "8.4"})
            ).status_code == 409
            expire_dispatch()
            assert (
                await client.patch(f"{path}/aliases", json=aliases)
            ).status_code == 200
            assert (await client.delete(path)).status_code == 502
            assert (await client.get(path)).json()["pending_action"] == "delete"
            expire_dispatch()
            assert (await client.delete(path)).status_code == 204

    asyncio.run(exercise())
    assert len(fake_agent.calls) == 6
    for first, retry in zip(fake_agent.calls[::2], fake_agent.calls[1::2], strict=True):
        assert mutation_params(first) == mutation_params(retry)


@pytest.mark.parametrize(
    ("error_message", "status"),
    [
        ("php: FPM version is not installed", 422),
        ("site request dispatch deadline has passed", 504),
    ],
)
def test_confirmed_rejection_releases_reserved_names(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    error_message: str,
    status: int,
) -> None:
    fake_agent.queue_error("validation", error_message)
    fake_agent.queue_result(
        {"docroot": "/home/other/web/xn--bcher-kva.example/public_html"}
    )
    fake_agent.queue_error("config_test_failed", "nginx rejected the config")
    fake_agent.queue_result({"php": "8.4"})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(SITES, json=SITE)
            assert response.status_code == status
            assert (await client.get(SITES)).json() == []
            response = await client.post(SITES, json={**SITE, "account_id": 2})
            assert response.status_code == 201, response.text
            path = f"{SITES}/{response.json()['id']}"
            response = await client.patch(
                f"{path}/aliases", json={"aliases": ["unavailable.example"]}
            )
            assert response.status_code == 502
            assert (await client.get(path)).json()["pending_action"] is None
            assert (
                await client.patch(f"{path}/php", json={"php_version": "8.4"})
            ).status_code == 200

    asyncio.run(exercise())


def test_connection_timeout_releases_site_reservations(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with browser(settings, agent_timeout=0.05) as client:
            assert (await client.post(SITES, json=SITE)).status_code == 504
            assert (await client.get(SITES)).json() == []
            assert fake_agent.calls == []

            fake_agent.queue_error("validation", "php: FPM version is not installed")
            fake_agent.queue_error(
                "validation", "site request dispatch deadline has passed"
            )
            fake_agent.queue_result({"docroot": "/home/tenant/web/site/public_html"})
            async with fake_agent.serve(), browser(settings) as connected:
                assert (await connected.post(SITES, json=SITE)).status_code == 422
                assert (await connected.get(SITES)).json() == []
                assert (await connected.post(SITES, json=SITE)).status_code == 504
                assert (await connected.get(SITES)).json() == []
                created = await connected.post(
                    SITES, json={**SITE, "php_version": "8.4"}
                )
                assert created.status_code == 201, created.text
            path = f"{SITES}/{created.json()['id']}"
            assert (
                await client.patch(f"{path}/aliases", json={"aliases": ["new.example"]})
            ).status_code == 504
            assert (await client.delete(path)).status_code == 504
            assert (await client.get(path)).json()["pending_action"] is None

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["site.create"] * 3


@pytest.mark.parametrize("applied", [False, True])
def test_reconciles_uncertain_create_after_rejected_retry(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    expire_dispatch: Callable[[], None],
    applied: bool,
) -> None:
    fake_agent.queue_response(b"bad create reply\n")
    fake_agent.queue_error("validation", "php: FPM version is not installed")
    fake_agent.queue_result(None)
    fake_agent.queue_result({"site": {"aliases": [], "php": "8.3", "request_id": None}})

    async def exercise() -> int:
        async with fake_agent.serve(), browser(settings) as client:
            assert (await client.post(SITES, json=SITE)).status_code == 502
            [site] = (await client.get(SITES)).json()
            path = f"{SITES}/{site['id']}"
            expire_dispatch()
            assert (await client.post(SITES, json=SITE)).status_code == 422
            assert (await client.post(f"{path}/reconcile")).status_code == 502
            assert (await client.post(f"{path}/reconcile")).status_code == 409
            assert (await client.get(path)).json()["pending_action"] == "create"
            assert (await client.delete(path)).status_code == 409

            receipt = mutation_params(fake_agent.calls[0])["request_id"]
            fake_agent.queue_result(
                {
                    "site": {"aliases": [], "php": "8.3", "request_id": receipt}
                    if applied
                    else None
                }
            )
            response = await client.post(f"{path}/reconcile")
            assert response.status_code == 200, response.text
            if applied:
                assert response.json() == {**site, "pending_action": None}
            else:
                assert response.json() is None
                assert (await client.get(path)).status_code == 404
                fake_agent.queue_result(
                    {"docroot": "/home/tenant/web/site/public_html"}
                )
                corrected = await client.post(
                    SITES, json={**SITE, "php_version": "8.4"}
                )
                assert corrected.status_code == 201, corrected.text
            return site["id"]

    site_id = asyncio.run(exercise())
    with Session(engine) as db:
        record = db.scalar(select(AuditLog).where(AuditLog.action == "site.reconcile"))
        assert record is not None
        assert (record.target, record.user_id, record.ip) == (
            f"site:{site_id}",
            1,
            "192.0.2.1",
        )
        assert record.details["applied"] is applied


@pytest.mark.parametrize("action", ["set_php", "set_aliases", "delete"])
@pytest.mark.parametrize("applied", [False, True])
def test_reconciles_pending_site_edits_and_deletions(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    action: str,
    applied: bool,
) -> None:
    alias = "new.example"
    legacy_aliases = ["WWW.Bücher.example", "EXTRA.example", "*.legacy.example"]
    pending = {
        "set_php": {"action": action, "php": "8.4"},
        "set_aliases": {"action": action, "aliases": [alias]},
        "delete": {"action": action},
    }[action]
    # Reservations written by the previous release did not have a dispatch cutoff.
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                Site(
                    id=10,
                    account_id=1,
                    domain="site.example",
                    aliases=legacy_aliases,
                    php_version="8.3",
                    pending_operation=pending,
                ),
                Site(id=11, account_id=1, domain="sibling.example", php_version="8.3"),
            ]
        )
        db.flush()
        db.add(Certificate(site_id=10, expires_at=datetime(2030, 1, 1)))

    version = "8.4" if applied and action == "set_php" else "8.3"
    aliases_changed = applied and action == "set_aliases"
    aliases = (
        [alias]
        if aliases_changed
        else ["www.xn--bcher-kva.example", "extra.example", "*.legacy.example"]
    )
    deleted = applied and action == "delete"
    fake_agent.queue_result(
        {
            "site": None
            if deleted
            else {"aliases": aliases, "php": version, "request_id": None}
        }
    )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            result = await client.post(f"{SITES}/10/reconcile")
            assert result.status_code == 200, result.text
            if deleted:
                assert result.json() is None
            else:
                assert result.json()["pending_action"] is None
                assert result.json()["aliases"] == (
                    [alias] if aliases_changed else legacy_aliases
                )
                assert result.json()["php_version"] == version
            assert (await client.get(f"{SITES}/11")).json()["php_version"] == version

    asyncio.run(exercise())
    with Session(engine) as db:
        assert (db.scalar(select(Certificate)) is None) is deleted
    assert [call["op"] for call in fake_agent.calls] == ["site.inspect"]


@pytest.mark.parametrize("reported_aliases", [["other.example"], ["www..example"], []])
def test_reconcile_keeps_pending_php_change_when_aliases_do_not_match(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    reported_aliases: list[str],
) -> None:
    pending = {"action": "set_php", "php": "8.4"}
    with Session(engine) as db, db.begin():
        db.add(
            Site(
                id=10,
                account_id=1,
                domain="site.example",
                aliases=["WWW.Bücher.example"],
                php_version="8.3",
                pending_operation=pending,
            )
        )
    fake_agent.queue_result(
        {"site": {"aliases": reported_aliases, "php": "8.4", "request_id": None}}
    )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            result = await client.post(f"{SITES}/10/reconcile")
            assert result.status_code == 409, result.text

    asyncio.run(exercise())
    with Session(engine) as db:
        site = db.get(Site, 10)
        assert site is not None
        assert site.pending_operation == pending
        assert site.php_version == "8.3"
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "site.reconcile"))
            is None
        )


def test_namespace_check_scales_to_thousands_of_aliases(
    settings: Settings, engine: Engine
) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            Site(
                account_id=2,
                domain="old.example",
                aliases=[f"alias-{i}.old.example" for i in range(5_000)],
                php_version="8.3",
            )
        )
    names = [f"alias-{i}.new.example" for i in range(5_000)]
    with Session(engine) as db, write_transaction(db):
        account = db.get(Account, 1)
        assert account is not None
        statements: list[str] = []

        @event.listens_for(db.connection(), "before_cursor_execute")
        def record_statement(_connection, _cursor, statement, *_args) -> None:
            statements.append(statement)

        sites._check_names(db, account.owner_user_id, "new.example", names, settings)

        # Look up the alias batch in the namespace index without loading stored
        # alias arrays and comparing every old name against every new name.
        assert len(statements) <= 8
        assert any("FROM site_names" in statement for statement in statements)
        assert all("sites.aliases" not in statement for statement in statements)


def test_site_namespace_migration_indexes_live_and_pending_names(
    settings: Settings, engine: Engine
) -> None:
    with migration_transaction(engine) as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0009")
        connection.exec_driver_sql(
            """
            INSERT INTO sites (id, account_id, domain, aliases, php_version, pending_operation)
            VALUES (
                1, 2, 'Bücher.example', '[".legacy.example", "deep.child.example"]', '8.3',
                '{"action":"set_aliases","aliases":["Pending.example"]}'
            )
            """
        )
    migrate(settings.db_url)

    with Session(engine) as db, write_transaction(db):
        account = db.get(Account, 1)
        assert account is not None
        for domain in (
            "xn--bcher-kva.example",
            "legacy.example",
            "deep.legacy.example",
            "child.example",
            "pending.example",
        ):
            with pytest.raises(sites.SiteConflict):
                sites._check_names(db, account.owner_user_id, domain, [], settings)
        site = db.get(Site, 1)
        assert site is not None
        site.pending_operation = None
        db.flush()
        sites._check_names(db, account.owner_user_id, "pending.example", [], settings)
        db.delete(site)
        db.flush()
        sites._check_names(db, account.owner_user_id, "legacy.example", [], settings)


def test_site_routes_require_admin_host_role_and_csrf(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with browser(settings) as client:
            client.headers.clear()
            for method, path, data in (
                ("GET", SITES, None),
                ("GET", f"{SITES}/1", None),
                ("POST", SITES, SITE),
                ("POST", f"{SITES}/1/reconcile", None),
                ("DELETE", f"{SITES}/1", None),
                ("PATCH", f"{SITES}/1/php", {"php_version": "8.4"}),
                ("PATCH", f"{SITES}/1/aliases", {"aliases": []}),
            ):
                for headers, status in (
                    ({}, 401),
                    (CLIENT_HEADERS, 401),
                    ({**ADMIN_HEADERS, "Host": settings.panel_domain}, 403),
                ):
                    assert (
                        await client.request(method, path, headers=headers, json=data)
                    ).status_code == status
                if method != "GET":
                    response = await client.request(
                        method,
                        path,
                        headers={"Cookie": ADMIN_HEADERS["Cookie"]},
                        json=data,
                    )
                    assert response.status_code == 403

    asyncio.run(exercise())
    assert fake_agent.calls == []


def test_client_subdomain_requires_an_owned_parent_exact_approval_and_site_capacity(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                Site(id=1, account_id=1, domain="parent.test", php_version="8.3"),
                Site(id=2, account_id=2, domain="foreign.test", php_version="8.3"),
                SiteDomainAssignment(account_id=1, domain="parent.test"),
            ]
        )
    domain = "shop.parent.test"
    payload = {"account_id": 1, "parent_site_id": 1, "domain": domain}
    path = f"https://{settings.panel_domain}/api/client/sites"
    docroot = f"/home/tenant/web/{domain}/public_html"
    fake_agent.queue_result({"docroot": docroot})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            for fields, status in [
                ({"parent_site_id": 2}, 404),
                ({"domain": "elsewhere.test"}, 422),
                ({}, 403),
            ]:
                response = await client.post(
                    path, json={**payload, **fields}, headers=CLIENT_HEADERS
                )
                assert response.status_code == status, response.text
            assert (
                await client.put(
                    f"{SITES}/domain-assignments",
                    json={"account_id": 1, "domain": domain, "approved": True},
                )
            ).status_code == 204
            assert (
                await client.post(path, json=payload, headers=CLIENT_HEADERS)
            ).status_code == 409
            with Session(engine) as db, db.begin():
                db.get_one(Plan, 1).max_sites = 2
            response = await client.post(path, json=payload, headers=CLIENT_HEADERS)
            assert response.status_code == 201, response.text
            assert response.json()["domain"] == domain

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["site.create"]
    assert fake_agent.calls[0]["params"]["domain"] == domain


def test_client_domain_edits_enforce_csrf_approval_namespace_and_account_plan_limit(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.get_one(Plan, 1).max_domain_attachments = 3
        db.add(Account(id=3, owner_user_id=2, plan_id=1, username="second"))
        db.flush()
        db.add_all(
            [
                Site(id=1, account_id=1, domain="primary.test", php_version="8.3"),
                Site(id=2, account_id=2, domain="foreign.test", php_version="8.3"),
                Site(id=3, account_id=3, domain="second.test", php_version="8.3"),
                Site(
                    id=4,
                    account_id=1,
                    domain="another.test",
                    aliases=["legacy.test"],
                    php_version="8.3",
                ),
            ]
        )
        for name in (
            "alias.test",
            "parked.test",
            "extra.test",
            "blog.foreign.test",
            "blog.second.test",
        ):
            db.add(SiteDomainAssignment(account_id=1, domain=name))

    base = f"https://{settings.panel_domain}/api/client/sites"
    desired = {"aliases": ["alias.test"], "pointers": ["parked.test"]}
    fake_agent.queue_result({**desired, "expires_at": "2099-06-15T12:34:56Z"})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            assert (
                await client.patch(
                    f"{base}/2/domains", json=desired, headers=CLIENT_HEADERS
                )
            ).status_code == 404
            assert (
                await client.patch(
                    f"{base}/1/domains",
                    json=desired,
                    headers={"Cookie": CLIENT_HEADERS["Cookie"]},
                )
            ).status_code == 403
            for names, status in [
                (["unapproved.test"], 403),
                (["blog.foreign.test"], 409),
                (["blog.second.test"], 409),
                (["legacy.test"], 409),
                (["panel.example.test"], 422),
                (["alias.test"], 422),
                (["parked.test", "extra.test"], 409),
            ]:
                response = await client.patch(
                    f"{base}/1/domains",
                    json={**desired, "pointers": names},
                    headers=CLIENT_HEADERS,
                )
                assert response.status_code == status, response.text
            response = await client.patch(
                f"{base}/1/domains", json=desired, headers=CLIENT_HEADERS
            )
            assert response.status_code == 200, response.text
            for key, value in desired.items():
                assert response.json()[key] == value
            visible = (await client.get(base, headers=CLIENT_HEADERS)).json()
            assert [site["id"] for site in visible] == [1, 3, 4]
            assert visible[0]["pointers"] == ["parked.test"]
            assert visible[0]["ssl_enabled"] is True

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["site.set_aliases"]
    assert mutation_params(fake_agent.calls[0]) == {
        "user": "tenant",
        "domain": "primary.test",
        "allow_reissue": False,
        **desired,
    }
    with Session(engine) as db:
        assert db.get_one(Certificate, 1).expires_at == datetime(
            2099, 6, 15, 12, 34, 56
        )
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "site.set_aliases"))
            is not None
        )
        assert db.get_one(Site, 1).pending_operation is None

        with pytest.raises(sites.SiteConflict):
            sites.check_primary_domain_available(db, 3, "parked.test", settings)


def test_reconcile_keeps_pending_pointer_reserved_and_records_its_confirmed_role(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    expire_dispatch: Callable[[], None],
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="primary.test", php_version="8.3"))
        db.add(SiteDomainAssignment(account_id=1, domain="parked.test"))
    path = f"https://{settings.panel_domain}/api/client/sites/1/domains"
    desired = {"aliases": [], "pointers": ["parked.test"]}
    fake_agent.queue_response(b"unconfirmed change\n")
    fake_agent.queue_result({"site": {**desired, "php": "8.3", "request_id": None}})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.patch(path, json=desired, headers=CLIENT_HEADERS)
            assert response.status_code == 502, response.text
            assert (
                await client.post(
                    SITES, json={**SITE, "account_id": 2, "domain": "shop.parked.test"}
                )
            ).status_code == 409
            assert (await client.post(f"{SITES}/1/reconcile")).status_code == 409
            expire_dispatch()
            response = await client.post(f"{SITES}/1/reconcile")
            assert response.status_code == 200, response.text
            assert response.json()["pointers"] == ["parked.test"]
            assert response.json()["aliases"] == []
            assert response.json()["pending_action"] is None

    asyncio.run(exercise())

    settings.license_dev = "0"
    fake_agent.queue_result({"aliases": [], "pointers": []})

    async def remove_under_restriction() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            assert (
                await client.patch(
                    path,
                    json={"aliases": ["other.test"], "pointers": []},
                    headers=CLIENT_HEADERS,
                )
            ).status_code == 402
            response = await client.patch(
                path, json={"aliases": [], "pointers": []}, headers=CLIENT_HEADERS
            )
            assert response.status_code == 200, response.text
            assert response.json()["pointers"] == []

    asyncio.run(remove_under_restriction())
    assert [call["op"] for call in fake_agent.calls] == [
        "site.set_aliases",
        "site.inspect",
        "site.set_aliases",
    ]


@pytest.mark.parametrize("job_status", ["queued", "failed"])
@pytest.mark.parametrize("remove", ["alias", "parked"])
def test_client_can_detach_a_domain_during_certificate_issuance_limits(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    job_status: str,
    remove: str,
) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            Site(
                id=1,
                account_id=1,
                domain="primary.test",
                php_version="8.3",
                aliases=["alias.test"],
                pointers=["parked.test", "retained.test"],
                ssl_enabled=True,
            )
        )
    base = f"https://{settings.panel_domain}/api/client/sites/1"
    desired = (
        {"aliases": [], "pointers": ["parked.test", "retained.test"]}
        if remove == "alias"
        else {"aliases": ["alias.test"], "pointers": ["retained.test"]}
    )
    fake_agent.queue_result({**desired, "expires_at": "2099-06-15T12:34:56Z"})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(f"{base}/ssl", headers=CLIENT_HEADERS)
            assert response.status_code == 202, response.text
            if job_status == "failed":
                with Session(engine) as db, db.begin():
                    job = db.get_one(Job, response.json()["job_id"])
                    job.status = "failed"
                    job.error = "ACME failed"
                    job.finished_at = datetime.now(UTC).replace(tzinfo=None)
                response = await client.post(f"{base}/ssl", headers=CLIENT_HEADERS)
                assert response.status_code == 429, response.text

            response = await client.patch(
                f"{base}/domains", json=desired, headers=CLIENT_HEADERS
            )
            assert response.status_code == 200, response.text
            for key, value in desired.items():
                assert response.json()[key] == value
            assert response.json()["ssl_enabled"] is True

    asyncio.run(exercise())

    assert [call["op"] for call in fake_agent.calls] == ["site.set_aliases"]
    assert mutation_params(fake_agent.calls[0]) == {
        "user": "tenant",
        "domain": "primary.test",
        "allow_reissue": False,
        **desired,
    }
    with Session(engine) as db:
        site = db.get_one(Site, 1)
        assert site.aliases == desired["aliases"]
        assert site.pointers == desired["pointers"]
        assert site.pending_operation is None
        assert db.scalars(select(Job.status)).one() == job_status
        actions = set(db.scalars(select(AuditLog.action)))
        assert "site.set_aliases" in actions
        assert ssl.DOMAIN_ORDER_RESERVED not in actions
        assert ssl.DOMAIN_ORDER_FINISHED not in actions


def test_client_domain_orders_share_the_issuance_budget_across_accounts(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=3, owner_user_id=2, plan_id=1, username="second"))
        db.flush()
        db.add(SiteDomainAssignment(account_id=1, domain="replacement.test"))
        db.add_all(
            [
                Site(
                    id=1,
                    account_id=1,
                    domain="primary.test",
                    php_version="8.3",
                    aliases=["alias.test"],
                    pointers=["parked.test"],
                    ssl_enabled=True,
                ),
                Site(id=2, account_id=3, domain="second.test", php_version="8.3"),
            ]
        )
    base = f"https://{settings.panel_domain}/api/client/sites"
    now = datetime.now(UTC).replace(tzinfo=None)
    replaced = {"aliases": ["replacement.test"], "pointers": []}

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:

            async def issue() -> tuple[int, int]:
                response = await client.post(f"{base}/2/ssl", headers=CLIENT_HEADERS)
                key = (
                    response.json()["job_id"]
                    if response.status_code == 202
                    else response.headers["Retry-After"]
                )
                return response.status_code, int(key)

            async def edit(body: dict[str, list[str]]) -> tuple[int, int]:
                response = await client.patch(
                    f"{base}/1/domains", json=body, headers=CLIENT_HEADERS
                )
                return response.status_code, int(
                    response.headers.get("Retry-After", "0")
                )

            status, job_id = await issue()
            assert status == 202
            assert (await edit(replaced))[0] == 429
            assert fake_agent.calls == []
            # Moving a name between roles preserves the certificate's name set.
            moved = {"aliases": ["alias.test", "parked.test"], "pointers": []}
            fake_agent.queue_result(moved)
            assert (await edit(moved))[0] == 200
            assert fake_agent.calls[-1]["params"]["allow_reissue"] is False

            with Session(engine) as db, db.begin():
                job = db.get_one(Job, job_id)
                job.status = "failed"
                job.finished_at = now
            status, retry = await edit(replaced)
            assert status == 429 and 0 < retry <= 900
            with Session(engine) as db, db.begin():
                job = db.get_one(Job, job_id)
                job.created_at = job.finished_at = now - timedelta(hours=2)

            started, complete = asyncio.Event(), asyncio.Event()

            async def fail_order() -> dict[str, JsonValue]:
                started.set()
                await complete.wait()
                return {
                    "ok": False,
                    "error": {"code": "command_failed", "message": "ACME failed"},
                }

            fake_agent.queue_response(fail_order())
            inline = asyncio.create_task(edit(replaced))
            try:
                await asyncio.wait_for(started.wait(), timeout=5)
                assert fake_agent.calls[-1]["params"]["allow_reissue"] is True
                status, retry = await issue()
                assert status == 429 and retry > 900
            finally:
                complete.set()
                status, _ = await inline
            assert status == 502
            status, retry = await issue()
            assert status == 429 and 0 < retry <= 900

            with Session(engine) as db, db.begin():
                events = list(
                    db.scalars(
                        select(AuditLog).where(
                            AuditLog.action.in_(
                                (ssl.DOMAIN_ORDER_RESERVED, ssl.DOMAIN_ORDER_FINISHED)
                            )
                        )
                    )
                )
                assert {event.action for event in events} == {
                    ssl.DOMAIN_ORDER_RESERVED,
                    ssl.DOMAIN_ORDER_FINISHED,
                }
                assert len(events) == 2
                for event in events:
                    event.created_at = now - timedelta(hours=1)
            status, job_id = await issue()
            assert status == 202
            with Session(engine) as db, db.begin():
                job = db.get_one(Job, job_id)
                job.status = "ok"
                job.created_at = job.finished_at = now - timedelta(minutes=30)
            for status, retry in (await issue(), await edit(replaced)):
                assert status == 429 and retry > 900
            assert len(fake_agent.calls) == 2

    asyncio.run(exercise())


def test_admin_can_detach_a_parked_domain_from_a_suspended_site(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
) -> None:
    settings.license_dev = "0"
    with Session(engine) as db, db.begin():
        db.get_one(Account, 1).status = "suspended"
        db.add(
            Site(
                id=1,
                account_id=1,
                domain="primary.test",
                php_version="8.3",
                aliases=["alias.test"],
                pointers=["parked.test"],
                ssl_enabled=True,
            )
        )
    unchanged = {"aliases": ["alias.test"]}
    removed = {**unchanged, "pointers": []}
    fake_agent.queue_result(unchanged)
    fake_agent.queue_result(removed)

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            path = f"{SITES}/1/aliases"
            response = await client.patch(path, json=unchanged)
            assert response.status_code == 200 and response.json()["pointers"] == [
                "parked.test"
            ]
            response = await client.patch(
                path, json={**unchanged, "pointers": ["unrelated.test"]}
            )
            assert response.status_code == 422
            response = await client.patch(path, json=removed, headers=CLIENT_HEADERS)
            assert response.status_code == 401
            response = await client.patch(path, json=removed)
            assert response.status_code == 200, response.text
            assert response.json()["pointers"] == []
            assert response.json()["aliases"] == ["alias.test"]
            assert response.json()["ssl_enabled"] is True

    asyncio.run(exercise())
    first, second = map(mutation_params, fake_agent.calls)
    assert "pointers" not in first
    assert second == {
        "user": "tenant",
        "domain": "primary.test",
        "allow_reissue": False,
        **removed,
    }
    with Session(engine) as db:
        assert db.get_one(Account, 1).status == "suspended"
        assert db.get_one(Site, 1).pending_operation is None
        logged = db.scalars(
            select(AuditLog).where(
                AuditLog.action == "site.set_aliases",
                AuditLog.details["allow_reissue"].as_boolean().is_(False),
            )
        ).one()
        assert logged.user_id == 1
