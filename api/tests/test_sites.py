import asyncio
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from time import perf_counter

import pytest
from alembic import command
from conftest import AgentCall, FakeAgent
from httpx2 import ASGITransport, AsyncClient
from pydantic import JsonValue
from sqlalchemy import Engine, select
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
from lpanel.models import Account, AuditLog, Certificate, Plan, Site, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, sites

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
    assert clear == {**delete, "aliases": []}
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
            async with fake_agent.serve():
                assert (await client.post(SITES, json=SITE)).status_code == 422
                assert (await client.get(SITES)).json() == []
                assert (await client.post(SITES, json=SITE)).status_code == 504
                assert (await client.get(SITES)).json() == []
                created = await client.post(SITES, json={**SITE, "php_version": "8.4"})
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
        start = perf_counter()
        sites._check_names(db, account.owner_user_id, "new.example", names, settings)
        elapsed = perf_counter() - start
        assert elapsed < 0.5, f"Namespace check under write lock took {elapsed:.3f}s"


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
