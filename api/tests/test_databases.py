import asyncio
import hmac
import re
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from alembic import command
from conftest import AgentReply, FakeAgent
from httpx2 import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import Connection, Engine, event, select, text
from sqlalchemy.orm import Session
from starlette.types import ASGIApp, Receive, Scope, Send

from lpanel.agent import BOOT_ID_PATH
from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate, migration_config, write_transaction
from lpanel.main import create_app
from lpanel.middleware import (
    DATABASE_BODY_LIMIT,
    PMA_EXCHANGE_PATH,
    PMA_EXCHANGE_SOCKET,
)
from lpanel.models import Account, AuditLog, Database, PhpMyAdminToken, Plan, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import accounts, auth, databases, doctor, orders, phpmyadmin

DATABASES = "/api/admin/databases"
PAIR = {"name": "tenant_store", "db_user": "tenant_app"}
CREATE = {"account_id": 1, **PAIR}
PASSWORD = "a supplied password! $"
PMA_LOGIN = {
    "username": f"pma_2000003600_{'a' * 32}_x{'b' * 31}",
    "password": "c" * 32,
    "database": PAIR["name"],
    "expires_at": 2_000_003_600,
}


def headers(role: str) -> dict[str, str]:
    return {
        "Cookie": f"{SESSION_COOKIE}={role}-token; {CSRF_COOKIE}={role}-csrf",
        CSRF_HEADER: f"{role}-csrf",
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
        secret_key="test-secret",
    )


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    engine = create_db_engine(settings.db_url, mode="rwc")
    with engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0007")
        connection.execute(
            text(
                "INSERT INTO users (id, name, role, password_hash, username, email) VALUES "
                "(1, 'Admin', 'admin', 'unused', 'admin', NULL), "
                "(2, 'Client', 'client', 'unused', NULL, 'client@example.test'), "
                "(3, 'Other', 'client', 'unused', NULL, 'other@example.test')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO plans (id, slug, name, description, price_cents, currency, "
                "period, disk_mb, bandwidth_gb, max_sites, max_databases, features) "
                "VALUES (1, 'starter', 'Starter', '', 0, 'USD', 'monthly', 512, 1, 1, 1, '[]')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO accounts (id, owner_user_id, plan_id, username) "
                "VALUES (1, 2, 1, 'tenant'), (2, 3, 1, 'other')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO databases (id, account_id, name, db_user) "
                "VALUES (12, 2, 'other_existing', 'other_existing')"
            )
        )
    engine.dispose()
    migrate(settings.db_url)
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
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
        headers=headers("admin"),
    ) as client:
        yield client


@pytest.fixture
def installed_phpmyadmin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    index = tmp_path / "index.php"
    index.touch()
    monkeypatch.setattr(phpmyadmin, "PMA_INDEX", index)
    return index


def exchange_transport(app: ASGIApp) -> ASGITransport:
    async def unix(scope: Scope, receive: Receive, send: Send) -> None:
        await app(
            {**scope, "server": (PMA_EXCHANGE_SOCKET, None), "client": None},
            receive,
            send,
        )

    return ASGITransport(app=unix)


def browser_proof(token: str, role: str) -> bool:
    nonce, proof = token.split(".")
    binding = auth.token_hash(f"phpmyadmin:{auth.token_hash(f'{role}-token')}")
    return hmac.compare_digest(
        proof, hmac.digest(binding.encode(), nonce.encode(), "sha256").hex()
    )


@pytest.mark.parametrize("username", [PMA_LOGIN["username"], f"pma${'a' * 28}"])
def test_phpmyadmin_launch_and_exchange_are_scoped_and_single_use(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    installed_phpmyadmin: Path,
    username: str,
) -> None:
    pma_login = {**PMA_LOGIN, "username": username}
    with Session(engine) as db, db.begin():
        db.add(Database(id=13, account_id=1, **PAIR))
        db.add(
            LoginSession(
                user_id=3,
                token_hash=auth.token_hash("other-token"),
                csrf_token="other-csrf",
                ip="192.0.2.1",
                user_agent="",
                expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
            )
        )

    async def exercise() -> None:
        app = create_app(settings)
        panel_url = f"https://{settings.panel_domain}"
        client_db = "/api/client/databases"
        fake_agent.queue_result(pma_login)
        external = ASGITransport(app=app, client=("192.0.2.42", 50000))
        local = exchange_transport(app)
        async with (
            fake_agent.serve(),
            AsyncClient(transport=external, base_url=panel_url) as client,
            AsyncClient(transport=local, base_url="http://localhost") as php,
        ):
            listing = await client.get(client_db, headers=headers("client"))
            assert [row["id"] for row in listing.json()] == [13]
            database_id = listing.json()[0]["id"]
            forbidden = await client.post(
                f"{client_db}/12/phpmyadmin", headers=headers("client")
            )
            assert forbidden.status_code == 404
            wrong_host = await client.post(
                f"{DATABASES}/13/phpmyadmin", headers=headers("admin")
            )
            assert wrong_host.status_code == 403
            no_csrf = await client.post(
                f"{client_db}/13/phpmyadmin",
                headers={"Cookie": headers("client")["Cookie"]},
            )
            assert no_csrf.status_code == 403
            issued = await client.post(
                f"{client_db}/{database_id}/phpmyadmin", headers=headers("client")
            )
            assert issued.status_code == 200
            assert issued.headers["Cache-Control"] == "no-store"
            token = issued.json()["token"]
            assert (
                issued.json()["url"]
                == f"{panel_url}/phpmyadmin/lpanel-signon.php?t={token}"
            )
            assert (
                await client.get(
                    "/api/internal/phpmyadmin/session",
                    headers={
                        "X-Lpanel-Pma-Entry": "lpanel-signon.php",
                        "X-Lpanel-Pma-Launch": token,
                    },
                )
            ).status_code == 401
            admitted = await client.get(
                "/api/internal/phpmyadmin/session", headers=headers("client")
            )
            assert admitted.status_code == 204
            assert admitted.headers["x-lpanel-pma-user"] == "2"
            assert "x-lpanel-pma-admin-launch" not in admitted.headers
            with Session(engine) as db:
                stored = db.get(PhpMyAdminToken, auth.token_hash(token))
                assert stored is not None
                assert stored.database_id == 13
                assert stored.launch_ip == "192.0.2.42"
                login = db.scalar(select(LoginSession).where(LoginSession.user_id == 2))
                assert login is not None and login.ip != stored.launch_ip
            body = {"token": token}
            assert browser_proof(token, "client")
            assert not browser_proof(token, "other")
            other = await client.post(
                f"{client_db}/12/phpmyadmin", headers=headers("other")
            )
            assert other.status_code == 200
            # The launch token is authenticated against the browser locally by
            # PHP, and a bearer exchange can select only its issued database.
            assert not browser_proof(other.json()["token"], "client")
            assert (await php.get("/api/health")).status_code == 403
            assert (
                await client.post(
                    PMA_EXCHANGE_PATH,
                    headers={**headers("client"), "X-Real-IP": "127.0.0.1"},
                    json=body,
                )
            ).status_code == 403
            assert (
                await php.post(PMA_EXCHANGE_PATH, json={**body, "database_id": 12})
            ).status_code == 422
            assert not fake_agent.calls

            results = await asyncio.gather(
                php.post(PMA_EXCHANGE_PATH, json=body),
                php.post(PMA_EXCHANGE_PATH, json=body),
            )
            assert sorted(result.status_code for result in results) == [200, 404]
            assert (
                next(result for result in results if result.status_code == 200).json()
                == pma_login
            )
            assert len(fake_agent.calls) == 1
            assert fake_agent.calls[0]["op"] == "db.temp_user_create"
            params = dict(fake_agent.calls[0]["params"])
            assert isinstance(params.pop("dispatch_deadline_ns"), int)
            assert params == {
                "user": "tenant",
                "browser": auth.token_hash(
                    f"phpmyadmin:{auth.token_hash('client-token')}"
                ),
                "admin": False,
                **PAIR,
            }

    asyncio.run(exercise())
    with Session(engine) as db:
        assert [row.database_id for row in db.scalars(select(PhpMyAdminToken))] == [12]
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [row.ip for row in rows] == ["192.0.2.42"] * 3
        assert [(row.action, row.target, row.user_id) for row in rows] == [
            ("db.phpmyadmin.issue", "database:13", 2),
            ("db.phpmyadmin.issue", "database:12", 3),
            ("db.phpmyadmin.exchange", "database:13", 2),
        ]


def test_admin_phpmyadmin_launch_on_client_host_uses_a_revocable_grant(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    installed_phpmyadmin: Path,
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Database(id=13, account_id=1, **PAIR))
    fake_agent.queue_result(PMA_LOGIN)

    async def exercise() -> None:
        app = create_app(settings)
        panel_url = f"https://{settings.panel_domain}"
        auth_path = "/api/internal/phpmyadmin/session"
        async with (
            fake_agent.serve(),
            browser(settings) as admin,
            AsyncClient(transport=ASGITransport(app=app), base_url=panel_url) as client,
            AsyncClient(
                transport=exchange_transport(app), base_url="http://localhost"
            ) as php,
        ):
            launched = await admin.post(f"{DATABASES}/13/phpmyadmin")
            assert launched.status_code == 200
            token = launched.json()["token"]
            assert (
                launched.json()["url"]
                == f"{panel_url}/phpmyadmin/lpanel-signon.php?t={token}"
            )
            assert "no-store" == launched.headers["cache-control"]
            signon = {
                "X-Lpanel-Pma-Entry": "lpanel-signon.php",
                "X-Lpanel-Pma-Launch": token,
            }
            assert (await admin.get(auth_path, headers=signon)).status_code == 403
            admitted = await client.get(auth_path, headers=signon)
            assert admitted.status_code == 204
            assert admitted.headers["x-lpanel-pma-admin-launch"] == "1"
            assert admitted.headers["x-lpanel-pma-user"] == "1"
            binding = admitted.headers["x-lpanel-pma-session"]
            assert hmac.compare_digest(
                binding, auth.token_hash(f"phpmyadmin:{auth.token_hash('admin-token')}")
            )

            exchanged = await php.post(PMA_EXCHANGE_PATH, json={"token": token})
            assert exchanged.status_code == 200
            grant = exchanged.json()["admin_grant"]
            assert fake_agent.calls[0]["params"]["admin"] is True
            assert (await client.get(auth_path, headers=signon)).status_code == 401
            assert (
                await php.post(PMA_EXCHANGE_PATH, json={"token": token})
            ).status_code == 404

            cookie = {"Cookie": f"{phpmyadmin.ADMIN_GRANT_COOKIE}={grant}"}
            authorized = await client.get(auth_path, headers=cookie)
            assert authorized.status_code == 204
            assert authorized.headers["x-lpanel-pma-session"] == binding
            assert authorized.headers["x-lpanel-pma-user"] == "1"
            assert "x-lpanel-pma-admin-launch" not in authorized.headers
            assert (
                await client.get("/api/client/me", headers=cookie)
            ).status_code == 401
            assert (await admin.get("/api/admin/me", headers=cookie)).status_code == 401
            tampered = cookie["Cookie"] + "0"
            assert (
                await client.get(auth_path, headers={"Cookie": tampered})
            ).status_code == 401
            assert (await admin.post("/api/auth/logout")).status_code == 204
            assert (await client.get(auth_path, headers=cookie)).status_code == 401

    asyncio.run(exercise())


def test_phpmyadmin_limits_launches_before_taking_the_write_lock(
    settings: Settings,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    installed_phpmyadmin: Path,
) -> None:
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                Database(id=13, account_id=1, **PAIR),
                Database(
                    id=14, account_id=1, name="tenant_second", db_user="tenant_second"
                ),
            ]
        )
        for user_id, name in [(2, "other-session"), (3, "other-user")]:
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=auth.token_hash(f"{name}-token"),
                    csrf_token=f"{name}-csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )

    now = 100.0
    monkeypatch.setattr(phpmyadmin, "monotonic", lambda: now)

    async def exercise() -> None:
        nonlocal now
        app = create_app(settings)
        writes: list[str] = []

        @event.listens_for(app.state.db, "before_cursor_execute")
        def record_write(
            _conn: Connection, _cursor: object, statement: str, *_args: object
        ) -> None:
            if statement == "BEGIN IMMEDIATE":
                writes.append(statement)

        base_url = f"https://{settings.panel_domain}/api/client/databases/"
        async with (
            AsyncClient(
                transport=ASGITransport(app=app, client=("192.0.2.1", 50000)),
                base_url=base_url,
            ) as client,
            AsyncClient(
                transport=ASGITransport(app=app, client=("192.0.2.2", 50000)),
                base_url=base_url,
            ) as alternate_ip,
        ):
            responses = await asyncio.gather(
                *(
                    client.post("13/phpmyadmin", headers=headers("client"))
                    for _ in range(7)
                )
            )
            assert sorted(response.status_code for response in responses) == [
                200
            ] * 6 + [429]
            assert len(writes) == 6

            now += 20
            blocked = await alternate_ip.post(
                "14/phpmyadmin", headers=headers("other-session")
            )
            assert blocked.status_code == 429
            assert blocked.headers["Retry-After"] == "40"
            assert blocked.headers["Cache-Control"] == "no-store"
            assert len(writes) == 6
            with Session(engine) as db:
                assert [
                    token.database_id for token in db.scalars(select(PhpMyAdminToken))
                ] == [13]
                assert len(db.scalars(select(AuditLog)).all()) == 6

            other = await client.post("12/phpmyadmin", headers=headers("other-user"))
            assert other.status_code == 200
            now += 40
            renewed = await alternate_ip.post(
                "14/phpmyadmin", headers=headers("other-session")
            )
            assert renewed.status_code == 200
            assert len(writes) == 8

    asyncio.run(exercise())


def test_phpmyadmin_admin_token_expires(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    installed_phpmyadmin: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = auth.utcnow()
    monkeypatch.setattr(phpmyadmin, "utcnow", lambda: now)

    async def exercise() -> None:
        nonlocal now
        async with browser(settings) as admin:
            response = await admin.post(f"{DATABASES}/12/phpmyadmin")
            assert response.status_code == 200
            token = response.json()["token"]
        with Session(engine) as db:
            stored = db.get(PhpMyAdminToken, auth.token_hash(token))
            assert stored is not None
            assert stored.expires_at == now + phpmyadmin.TOKEN_LIFETIME
        now += phpmyadmin.TOKEN_LIFETIME
        async with AsyncClient(
            transport=exchange_transport(create_app(settings)),
            base_url="http://localhost",
        ) as php:
            assert (
                await php.post(PMA_EXCHANGE_PATH, json={"token": token})
            ).status_code == 404
        assert not fake_agent.calls

    asyncio.run(exercise())


def test_phpmyadmin_limits_database_launches_across_users(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(phpmyadmin, "monotonic", lambda: 150.0)
    limiter = phpmyadmin.LaunchLimiter()
    for i in range(phpmyadmin.DATABASE_LAUNCH_LIMIT):
        assert limiter.retry_after(User(id=i, role="client"), 12) is None
    assert limiter.retry_after(User(id=42, role="client"), 12) == 60
    assert limiter.retry_after(User(id=42, role="client"), 13) is None
    assert limiter.retry_after(User(id=43, role="admin"), 12) is None


def test_phpmyadmin_availability_requires_installation(
    settings: Settings,
    engine: Engine,
    installed_phpmyadmin: Path,
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Database(id=13, account_id=1, **PAIR))

    async def exercise() -> None:
        async with (
            browser(settings) as admin,
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.panel_domain}",
                headers=headers("client"),
            ) as client,
        ):
            client_databases = "/api/client/databases"
            for request, path in [(admin, DATABASES), (client, client_databases)]:
                assert (await request.get(path)).json()[0][
                    "phpmyadmin_available"
                ] is True
            installed_phpmyadmin.unlink()
            for request, path, database_id in [
                (admin, DATABASES, 12),
                (client, client_databases, 13),
            ]:
                assert (await request.get(path)).json()[0][
                    "phpmyadmin_available"
                ] is False
                assert (
                    await request.post(f"{path}/{database_id}/phpmyadmin")
                ).status_code == 503

    asyncio.run(exercise())
    with Session(engine) as db:
        assert db.scalars(select(PhpMyAdminToken)).all() == []


def test_restricted_license_blocks_databases_creation(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    settings.license_dev = "0"

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(DATABASES, json=CREATE)
            assert response.status_code == 402
            assert response.json()["code"] == "license_restricted"

    asyncio.run(exercise())
    assert fake_agent.calls == []


def previous_limits(user: str) -> dict[str, dict[str, int]]:
    return {"mariadb": {f"{user}_db": 17}, "postgresql": {f"{user}_pg": 19}}


@pytest.mark.parametrize("refusal", ["capacity", "account"])
def test_plan_refusal_preserves_plan_and_restores_earlier_account_limits(
    refusal: str, settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                Database(
                    account_id=1,
                    name="tenant_pg",
                    db_user="tenant_pg",
                    engine="postgresql",
                ),
                Database(
                    account_id=2,
                    name="other_pg",
                    db_user="other_pg",
                    engine="postgresql",
                ),
            ]
        )
    if refusal == "capacity":
        fake_agent.queue_error("conflict", "Insufficient tenant connection capacity")
    else:
        fake_agent.queue_result({"available": True})
        fake_agent.queue_result(
            {
                "user": "tenant",
                "max_user_connections": 45,
                "previous": previous_limits("tenant"),
            }
        )
        fake_agent.queue_error("conflict", "PostgreSQL refused the new limit")
        fake_agent.queue_result({"restored": True})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.patch(
                "/api/admin/plans/1",
                json={
                    "max_db_user_connections": 45,
                    "description": "changed",
                    "revision": 0,
                },
            )
            assert response.status_code == 409, response.text

    asyncio.run(exercise())
    check, *updates = fake_agent.calls
    assert check["op"] == "postgresql.validate_connection_limits"
    assert check["params"] == {"users": ["other", "tenant"], "max_user_connections": 45}
    assert [entry["op"] for entry in updates] == ["db.set_connection_limit"] * len(
        updates
    )
    params = [
        {
            key: value
            for key, value in entry["params"].items()
            if key != "dispatch_deadline_ns"
        }
        for entry in updates
    ]
    assert params == (
        []
        if refusal == "capacity"
        else [
            {"user": "tenant", "max_user_connections": 45, "capture_previous": True},
            {"user": "other", "max_user_connections": 45, "capture_previous": True},
            {"user": "tenant", "previous": previous_limits("tenant")},
        ]
    )
    with Session(engine) as db:
        plan = db.get(Plan, 1)
        assert plan is not None
        assert (plan.max_db_user_connections, plan.revision, plan.description) == (
            20,
            0,
            "",
        )
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "plan.update")) is None
        )


def test_plan_changes_and_rebuild_reconcile_database_logins(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    plan = {"create": [], "change": [], "delete": [], "unmanaged": []}
    for result in (
        {
            "user": "tenant",
            "max_user_connections": 7,
            "previous": previous_limits("tenant"),
        },
        {
            "user": "other",
            "max_user_connections": 7,
            "previous": previous_limits("other"),
        },
        {
            "user": "other",
            "max_user_connections": 13,
            "previous": previous_limits("other"),
        },
        plan,
        plan,
        {"user": "tenant", "max_user_connections": 7},
        {"user": "other", "max_user_connections": 13},
    ):
        fake_agent.queue_result(result)

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            path = "/api/admin/plans"
            for value in (0, 101):
                rejected = await client.patch(
                    f"{path}/1", json={"max_db_user_connections": value, "revision": 0}
                )
                assert rejected.status_code == 422
            changed = await client.patch(
                f"{path}/1", json={"max_db_user_connections": 7, "revision": 0}
            )
            assert changed.status_code == 200, changed.text
            assert changed.json()["max_db_user_connections"] == 7
            new = await client.post(
                path,
                json={
                    "slug": "custom",
                    "name": "Custom",
                    "price_cents": 0,
                    "currency": "USD",
                    "period": "monthly",
                    "disk_mb": 512,
                    "bandwidth_gb": 1,
                    "max_sites": 1,
                    "max_databases": 1,
                    "max_db_user_connections": 13,
                },
            )
            assert new.status_code == 201, new.text
            moved = await client.patch(
                "/api/admin/accounts/2", json={"plan_id": new.json()["id"]}
            )
            assert moved.status_code == 200, moved.text
            rebuild = "/api/admin/system/rebuild"
            assert (await client.post(rebuild, json={"dry_run": True})).json() == plan
            assert (await client.post(rebuild)).json() == plan

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "db.set_connection_limit",
        "db.set_connection_limit",
        "db.set_connection_limit",
        "system.rebuild",
        "system.rebuild",
        "db.set_connection_limit",
        "db.set_connection_limit",
    ]
    # Tenant has no database row in SQLite. Agent reconciliation must still
    # cover that account's quick-app database logins.
    for index, user, limit in [
        (0, "tenant", 7),
        (1, "other", 7),
        (2, "other", 13),
        (5, "tenant", 7),
        (6, "other", 13),
    ]:
        params = fake_agent.calls[index]["params"].copy()
        assert isinstance(params.pop("dispatch_deadline_ns"), int)
        expected: dict[str, str | int | bool] = {
            "user": user,
            "max_user_connections": limit,
        }
        if index < 3:
            expected["capture_previous"] = True
        assert params == expected


def test_database_lifecycle(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    installed_phpmyadmin: Path,
) -> None:
    for result in (PAIR, PAIR, PAIR, {"deleted": True}, PAIR):
        fake_agent.queue_result(result)

    async def exercise() -> tuple[int, str, str]:
        async with fake_agent.serve(), browser(settings) as client:
            existing = await client.get(f"{DATABASES}/12")
            assert existing.status_code == 200
            assert existing.json()["name"] == "other_existing"
            assert existing.json()["pending_action"] is None

            response = await client.post(DATABASES, json=CREATE)
            assert response.status_code == 201, response.text
            assert response.headers["Cache-Control"] == "no-store"
            database = response.json()
            password = database.pop("password")
            assert re.fullmatch(r"[A-Za-z0-9_-]{16,128}", password)
            database_id = database["id"]
            path = f"{DATABASES}/{database_id}"
            assert database == {
                **CREATE,
                "id": database_id,
                "engine": "mariadb",
                "pending_action": None,
                "password_reset_required": False,
                "created_at": database["created_at"],
            }
            assert (await client.get(path)).json() == database
            assert (await client.get(DATABASES)).json() == [
                {**existing.json(), "phpmyadmin_available": True},
                {**database, "phpmyadmin_available": True},
            ]
            assert (await client.post(DATABASES, json=CREATE)).status_code == 409

            reset = f"{path}/reset-password"
            response = await client.post(reset, json={"password": PASSWORD})
            assert response.status_code == 200, response.text
            assert response.json() == database
            response = await client.post(reset)
            assert response.status_code == 200, response.text
            reset_password = response.json()["password"]
            assert reset_password != password
            assert (await client.get(path)).json() == database
            assert (await client.delete(path)).status_code == 204

            response = await client.post(
                DATABASES, json={**CREATE, "password": PASSWORD}
            )
            assert response.status_code == 201, response.text
            assert "password" not in response.json()
            assert response.json()["id"] > database_id > 12
            assert (await client.delete(path)).status_code == 404
            return database_id, password, reset_password

    database_id, password, reset_password = asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "db.create",
        "db.set_password",
        "db.set_password",
        "db.delete",
        "db.create",
    ]
    for call, credential in zip(
        fake_agent.calls,
        (password, PASSWORD, reset_password, None, PASSWORD),
        strict=True,
    ):
        params = call["params"].copy()
        assert isinstance(params.pop("dispatch_deadline_ns"), int)
        expected = {"user": "tenant", **PAIR}
        if credential is not None:
            expected["password"] = credential
            expected["max_user_connections"] = 20
        if call["op"] == "db.create":
            request_id = params.pop("request_id")
            assert isinstance(request_id, str) and re.fullmatch(
                r"[0-9a-f]{32}", request_id
            )
        assert params == expected

    with Session(engine) as db:
        records = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [record.action for record in records[:8]] == [
            "db.create_requested",
            "db.create",
            "db.set_password_requested",
            "db.set_password",
            "db.set_password_requested",
            "db.set_password",
            "db.delete_requested",
            "db.delete",
        ]
        for record in records[:8]:
            assert record.target == f"database:{database_id}"
            assert record.user_id == 1
            assert record.ip == "192.0.2.1"
            assert record.details == CREATE
        assert all(
            row.pending_operation is None for row in db.scalars(select(Database))
        )


def test_database_routes_require_admin_host_session_and_csrf(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with browser(settings) as client:
            for method, path in (
                ("GET", DATABASES),
                ("GET", f"{DATABASES}/12"),
                ("POST", DATABASES),
                ("POST", f"{DATABASES}/12/reset-password"),
                ("POST", f"{DATABASES}/12/reconcile"),
                ("DELETE", f"{DATABASES}/12"),
            ):
                response = await client.request(method, path, headers=headers("client"))
                assert response.status_code == 401
                response = await client.request(
                    method, path, headers={"Host": settings.panel_domain}
                )
                assert response.status_code == 403
            denied = await client.post(
                DATABASES, json=CREATE, headers={CSRF_HEADER: "invalid"}
            )
            assert denied.status_code == 403
            denied = await client.post(
                f"{DATABASES}/12/reconcile", headers={CSRF_HEADER: "invalid"}
            )
            assert denied.status_code == 403

    asyncio.run(exercise())
    assert not fake_agent.calls
    with Session(engine) as db:
        assert not db.scalars(select(AuditLog)).all()


def test_validation_and_definitive_conflict_release_reservation(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    fake_agent.queue_error("conflict", PASSWORD)
    fake_agent.queue_result(PAIR)

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            for key, value in (
                ("name", "other_store"),
                ("db_user", "other_app"),
                ("db_user", "tenant_" + "a" * 17),
                ("name", "tenant_store\n"),
                ("password", "password with a quote'"),
                ("password", ""),
                ("password", "tab\tinside a password"),
            ):
                response = await client.post(DATABASES, json={**CREATE, key: value})
                assert response.status_code == 422
                if key == "password" and value:
                    assert value not in response.text
            assert (
                await client.post(DATABASES, json={**CREATE, "account_id": 99})
            ).status_code == 404
            response = await client.post(
                DATABASES, content=b" " * (DATABASE_BODY_LIMIT + 1)
            )
            assert response.status_code == 413
            assert not fake_agent.calls

            response = await client.post(
                DATABASES, json={**CREATE, "password": PASSWORD}
            )
            assert response.status_code == 409
            assert PASSWORD not in response.text
            assert [row["id"] for row in (await client.get(DATABASES)).json()] == [12]

            response = await client.post(DATABASES, json=CREATE)
            assert response.status_code == 201, response.text

    asyncio.run(exercise())
    with Session(engine) as db:
        records = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [record.action for record in records] == [
            "db.create_requested",
            "db.create_requested",
            "db.create",
        ]
        assert all(record.details == CREATE for record in records)


def test_interrupted_mutations_can_retry_without_plaintext_state(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1
    monkeypatch.setattr(databases, "monotonic_ns", lambda: now)

    async def exercise() -> None:
        nonlocal now
        first_reply: asyncio.Future[AgentReply] = (
            asyncio.get_running_loop().create_future()
        )
        fake_agent.queue_response(first_reply)
        fake_agent.queue_result(PAIR)
        fake_agent.queue_result({"deleted": False})
        fake_agent.queue_result({"deleted": True})
        async with fake_agent.serve(), browser(settings) as client:
            request = asyncio.create_task(client.post(DATABASES, json=CREATE))
            async with asyncio.timeout(5):
                while not fake_agent.calls:
                    await asyncio.sleep(0.005)
            # The agent is waiting and can be observed after SQLite commits the intent.
            with Session(engine) as db, write_transaction(db):
                pending = db.scalar(
                    select(Database).where(Database.name == PAIR["name"])
                )
                assert pending is not None
                database_id = pending.id
                assert pending.pending_action == "create"
                assert fake_agent.calls[0]["params"]["password"] not in str(
                    pending.pending_operation
                )
                assert db.scalar(select(AuditLog.action)) == "db.create_requested"
            path = f"{DATABASES}/{database_id}"
            assert (await client.delete("/api/admin/accounts/1")).status_code == 409
            first_reply.set_result(
                {
                    "ok": False,
                    "error": {"code": "internal", "message": "request timed out"},
                }
            )
            assert (await request).status_code == 504
            assert (await client.post(DATABASES, json=CREATE)).status_code == 409

            deadline = fake_agent.calls[-1]["params"]["dispatch_deadline_ns"]
            assert isinstance(deadline, int)
            now = deadline
            response = await client.post(DATABASES, json=CREATE)
            assert response.status_code == 201, response.text
            assert response.json()["id"] == database_id
            assert (
                response.json()["password"] == fake_agent.calls[0]["params"]["password"]
            )
            assert (
                fake_agent.calls[0]["params"]["password"]
                == fake_agent.calls[1]["params"]["password"]
            )
            assert (
                fake_agent.calls[0]["params"]["request_id"]
                == fake_agent.calls[1]["params"]["request_id"]
            )
            assert response.json()["pending_action"] is None

            assert (await client.delete(path)).status_code == 502
            assert (await client.get(path)).json()["pending_action"] == "delete"
            assert (await client.post(f"{path}/reset-password")).status_code == 409
            deadline = fake_agent.calls[-1]["params"]["dispatch_deadline_ns"]
            assert isinstance(deadline, int)
            now = deadline
            assert (await client.delete(path)).status_code == 204
            assert (await client.get(path)).status_code == 404

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "supplied", [True, False], ids=["lost-password", "rotated-key"]
)
def test_reconcile_interrupted_create_without_the_original_password(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    supplied: bool,
) -> None:
    now = 1
    monkeypatch.setattr(databases, "monotonic_ns", lambda: now)
    fake_agent.queue_response(None)
    fake_agent.queue_error("conflict", "existing credentials do not match")
    fake_agent.queue_result({**PAIR, "created": True})
    fake_agent.queue_result(PAIR)
    fake_agent.queue_result({"deleted": True})

    async def exercise() -> None:
        nonlocal now
        body = {**CREATE, "password": PASSWORD} if supplied else CREATE
        async with fake_agent.serve():
            async with browser(settings, agent_timeout=0.25) as client:
                assert (await client.post(DATABASES, json=body)).status_code == 504
                rows = (await client.get(DATABASES)).json()
                path = f"{DATABASES}/{rows[-1]['id']}"
                assert rows[-1]["pending_action"] == "create"
                assert (await client.post(f"{path}/reconcile")).status_code == 409
                assert len(fake_agent.calls) == 1

            now += 1_000_000_000
            rotated = settings.model_copy(update={"secret_key": SecretStr("rotated")})
            async with browser(rotated) as client:
                if supplied:
                    body = {**CREATE, "password": "a replacement password"}
                assert (await client.post(DATABASES, json=body)).status_code == 409
                assert (await client.post(f"{path}/reset-password")).status_code == 409

                response = await client.post(f"{path}/reconcile")
                assert response.status_code == 200, response.text
                assert response.json()["pending_action"] is None
                assert response.json()["password_reset_required"] is True
                assert "password" not in response.json()
                assert (await client.get(path)).json()[
                    "password_reset_required"
                ] is True

                response = await client.post(f"{path}/reset-password")
                assert response.status_code == 200, response.text
                assert response.json()["password_reset_required"] is False
                assert (
                    response.json()["password"]
                    != fake_agent.calls[0]["params"]["password"]
                )
                assert (await client.delete(path)).status_code == 204

    asyncio.run(exercise())
    first, retry, recover, reset, delete = fake_agent.calls
    assert [call["op"] for call in (first, retry, recover, reset, delete)] == [
        "db.create",
        "db.create",
        "db.reconcile",
        "db.set_password",
        "db.delete",
    ]
    assert first["params"]["password"] != retry["params"]["password"]
    assert first["params"]["request_id"] == retry["params"]["request_id"]
    params = recover["params"].copy()
    assert isinstance(params.pop("dispatch_deadline_ns"), int)
    assert params == {
        "user": "tenant",
        **PAIR,
        "request_id": first["params"]["request_id"],
    }
    with Session(engine) as db:
        entries = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [entry.action for entry in entries] == [
            "db.create_requested",
            "db.create_requested",
            "db.reconcile_requested",
            "db.reconcile_created",
            "db.set_password_requested",
            "db.set_password",
            "db.delete_requested",
            "db.delete",
        ]
        assert all(entry.details == CREATE for entry in entries)


def test_delete_pending_creation_unblocks_account_deletion(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1
    monkeypatch.setattr(databases, "monotonic_ns", lambda: now)
    fake_agent.queue_response(None)
    fake_agent.queue_error("conflict", "unproven provisioning")
    fake_agent.queue_response(None)
    fake_agent.queue_result({"deleted": True})
    fake_agent.queue_result({"user": "tenant", "deleted": True})

    async def exercise() -> None:
        nonlocal now
        account = "/api/admin/accounts/1"
        async with fake_agent.serve(), browser(settings, agent_timeout=0.25) as client:
            body = {**CREATE, "password": PASSWORD}
            assert (await client.post(DATABASES, json=body)).status_code == 504
            rows = (await client.get(DATABASES)).json()
            path = f"{DATABASES}/{rows[-1]['id']}"

            assert (await client.delete(path)).status_code == 409
            assert len(fake_agent.calls) == 1

            now += 1_000_000_000
            assert (await client.delete(path)).status_code == 409
            assert (await client.get(path)).json()["pending_action"] == "create"

            assert (await client.delete(path)).status_code == 504
            assert (await client.get(path)).json()["pending_action"] == "delete"
            assert (await client.post(DATABASES, json=body)).status_code == 409
            assert (await client.delete(path)).status_code == 409
            assert len(fake_agent.calls) == 3

            now += 1_000_000_000
            assert (await client.delete(path)).status_code == 204
            assert (await client.get(path)).status_code == 404
            assert (await client.delete(account)).status_code == 204

    asyncio.run(exercise())
    create, *deletes, account_delete = fake_agent.calls
    assert create["op"] == "db.create"
    assert account_delete["op"] == "account.delete"
    for delete in deletes:
        assert delete["op"] == "db.delete"
        params = delete["params"].copy()
        assert isinstance(params.pop("dispatch_deadline_ns"), int)
        assert params == {
            "user": "tenant",
            **PAIR,
            "request_id": create["params"]["request_id"],
        }
    with Session(engine) as db:
        entries = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [entry.action for entry in entries] == [
            "db.create_requested",
            "db.delete_requested",
            "db.delete_requested",
            "db.delete_requested",
            "db.delete",
            "account.delete_requested",
            "account.delete",
        ]


def test_reconcile_preserves_pending_state_until_agent_confirms_absence(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, write_transaction(db):
        row = Database(account_id=1, **PAIR, pending_operation={"action": "create"})
        db.add(row)
        db.flush()
        path = f"{DATABASES}/{row.id}"
    fake_agent.queue_error("conflict", "unproven provisioning")
    fake_agent.queue_result({**PAIR, "created": True})
    fake_agent.queue_result({**PAIR, "db_user": "tenant_mismatch", "created": False})
    fake_agent.queue_result({**PAIR, "created": False})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            for expected in (409, 502, 502):
                assert (await client.post(f"{path}/reconcile")).status_code == expected
                assert (await client.get(path)).json()["pending_action"] == "create"
                assert (await client.delete(path)).status_code == 409
            response = await client.post(f"{path}/reconcile")
            assert response.status_code == 200 and response.json() is None
            assert (await client.get(path)).status_code == 404

    asyncio.run(exercise())
    assert all("request_id" not in call["params"] for call in fake_agent.calls)
    with Session(engine) as db:
        assert db.scalars(select(AuditLog.action).order_by(AuditLog.id)).all() == [
            "db.reconcile_requested",
            "db.reconcile_requested",
            "db.reconcile_requested",
            "db.reconcile_requested",
            "db.reconcile_absent",
        ]


def test_pre_dispatch_timeout_drops_new_reservation(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with browser(settings, agent_timeout=0.01) as client:
            assert (await client.post(DATABASES, json=CREATE)).status_code == 504
            assert [row["id"] for row in (await client.get(DATABASES)).json()] == [12]

    asyncio.run(exercise())
    assert not fake_agent.calls
    with Session(engine) as db:
        assert db.scalar(select(AuditLog.action)) == "db.create_requested"


def test_admin_can_rotate_database_password_while_suspended(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, write_transaction(db):
        account = db.get(Account, 1)
        assert account is not None
        account.status = "suspended"
        row = Database(account_id=1, **PAIR, password_reset_required=True)
        db.add(row)
        db.flush()
        path = f"{DATABASES}/{row.id}/reset-password"
    fake_agent.queue_result(PAIR)

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(path, json={"password": PASSWORD})
            assert response.status_code == 200, response.text
            assert response.json()["password_reset_required"] is False

            with Session(engine) as db, write_transaction(db):
                account = db.get(Account, 1)
                assert account is not None and account.status == "suspended"
                account.deletion_pending = True
            assert (
                await client.post(path, json={"password": PASSWORD})
            ).status_code == 409

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["db.set_password"]


@pytest.mark.parametrize("action", ["create", "delete"])
def test_account_deletion_cleans_up_uncertain_database_creation(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, action: str
) -> None:
    with Session(engine) as db, write_transaction(db):
        row = Database(
            account_id=1,
            **PAIR,
            pending_operation={"action": action, "request_id": "b" * 32},
        )
        db.add(row)
        db.flush()
        path = f"{DATABASES}/{row.id}"
    fake_agent.queue_response(b"")
    fake_agent.queue_result({"user": "tenant", "deleted": True})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            account = "/api/admin/accounts/1"
            assert (await client.delete(account)).status_code == 503
            assert (await client.get(account)).json()["status"] == "deleting"
            assert (await client.get(path)).json()["pending_action"] == action

            assert (await client.delete(account)).status_code == 204
            assert (await client.get(account)).status_code == 404
            assert (await client.get(path)).status_code == 404
            assert (await client.get(DATABASES + "/12")).status_code == 200

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["account.delete"] * 2


def test_account_deletion_fences_late_database_creates_before_username_reuse(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 100
    cutoff = 200
    monkeypatch.setattr(accounts, "monotonic_ns", lambda: now)
    with Session(engine) as db, write_transaction(db):
        db.add(
            Database(
                account_id=1,
                **PAIR,
                pending_operation={
                    "action": "create",
                    "boot_id": BOOT_ID_PATH.read_text().strip(),
                    "deadline_ns": cutoff,
                    "request_id": "b" * 32,
                },
            )
        )
    fake_agent.queue_result({"user": "tenant", "deleted": True})
    fake_agent.queue_result({"user": "tenant", "disk_mb": 512})

    async def exercise() -> None:
        nonlocal now
        create = {"owner_user_id": 3, "plan_id": 1, "username": "tenant"}
        async with fake_agent.serve(), browser(settings) as client:
            assert (await client.delete("/api/admin/accounts/1")).status_code == 204
            assert (
                await client.post("/api/admin/accounts", json=create)
            ).status_code == 409
            now = cutoff
            assert (
                await client.post("/api/admin/accounts", json=create)
            ).status_code == 201

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "account.delete",
        "account.create",
    ]


def test_reconcile_orphaned_login_clears_pending_database_after_agent_cleanup(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, write_transaction(db):
        row = Database(
            account_id=1,
            **PAIR,
            pending_operation={"action": "create", "request_id": "b" * 32},
        )
        db.add(row)
        db.flush()
        path = f"{DATABASES}/{row.id}"
    fake_agent.queue_result({**PAIR, "created": False})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(f"{path}/reconcile")
            assert response.status_code == 200 and response.json() is None
            assert (await client.get(path)).status_code == 404

    asyncio.run(exercise())
    assert fake_agent.calls[0]["op"] == "db.reconcile"
    assert fake_agent.calls[0]["params"]["request_id"] == "b" * 32


@pytest.mark.parametrize(
    ("message", "status"),
    [
        ("request timed out", 504),
        ("request timed out; database creation recovery is pending", 504),
        ("database recovery state unavailable", 502),
    ],
)
def test_agent_side_deadline_maps_to_gateway_timeout(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, message: str, status: int
) -> None:
    fake_agent.queue_error("internal", message)

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(DATABASES, json=CREATE)
            assert response.status_code == status
            rows = (await client.get(DATABASES)).json()
            assert rows[-1]["pending_action"] == "create"

    asyncio.run(exercise())


def test_postgresql_enable_is_admin_only_and_runs_as_an_audited_job(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    from lpanel.services import jobs, postgresql

    async def exercise() -> None:
        app = create_app(settings)
        target = f"{DATABASES}/postgresql"
        async with (
            fake_agent.serve(),
            browser(settings) as admin,
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=f"https://{settings.panel_domain}",
            ) as client,
        ):
            assert (
                await client.post(target, headers=headers("admin"))
            ).status_code == 403
            assert (
                await admin.post(target, headers=headers("client"))
            ).status_code == 401
            assert (
                await admin.post(target, headers={CSRF_HEADER: "wrong"})
            ).status_code == 403
            assert (
                await client.post(
                    "/api/client/databases/postgresql", headers=headers("client")
                )
            ).status_code == 405
            reserved = await admin.post(
                "/api/admin/accounts",
                json={"owner_user_id": 2, "plan_id": 1, "username": "postgres"},
            )
            assert reserved.status_code == 422
            fake_agent.queue_result(
                {"enabled": False, "socket": "/run/postgresql", "port": 55432}
            )
            response = await admin.get(target)
            assert response.json()["enabled"] is False
            assert response.json()["pending_job_id"] is None
            queued = await admin.post(target)
            assert queued.status_code == 202
            assert (await admin.post(target)).json() == queued.json()
            job = jobs.claim_next_job(engine, include_kind=postgresql.ENABLE)
            assert job is not None and str(job.id) == queued.json()["job_id"]
            fake_agent.queue_result(
                {"enabled": True, "socket": "/run/postgresql", "port": 55432}
            )
            outcome = await postgresql.run_job(app.state.agent, app.state.license, job)
            assert outcome.error is None, outcome
            assert [call["op"] for call in fake_agent.calls] == [
                "postgresql.status",
                "postgresql.enable",
            ]

    asyncio.run(exercise())
    with Session(engine) as db:
        entry = db.scalar(select(AuditLog).where(AuditLog.action == "job.enqueue"))
        assert entry is not None and entry.details == {"action": "postgresql.enable"}


def test_postgresql_crud_reuses_plan_limits_and_scopes_access(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    installed_phpmyadmin: Path,
) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            Database(
                id=13,
                account_id=2,
                name="other_pg",
                db_user="other_pg",
                engine="postgresql",
            )
        )

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            browser(settings) as admin,
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.panel_domain}",
                headers=headers("client"),
            ) as client,
        ):
            path = "/api/client/databases"
            assert (
                await client.post(
                    path, json={**CREATE, "account_id": 2, "engine": "postgresql"}
                )
            ).status_code == 404
            assert (await client.delete(f"{path}/13")).status_code == 404
            assert (await client.post(f"{path}/13/reset-password")).status_code == 404
            assert fake_agent.calls == []

            fake_agent.queue_result(PAIR)
            response = await client.post(path, json={**CREATE, "engine": "postgresql"})
            assert response.status_code == 201, response.text
            assert response.headers["cache-control"] == "no-store"
            assert (
                response.json()["password"]
                == fake_agent.calls[-1]["params"]["password"]
            )
            assert fake_agent.calls[-1]["params"]["max_user_connections"] == 20

            listing = (await client.get(path)).json()
            assert len(listing) == 1
            database = listing[0]
            assert database["engine"] == "postgresql"
            assert database["phpmyadmin_available"] is False
            assert (
                await client.post(f"{path}/{database['id']}/phpmyadmin")
            ).status_code == 404
            assert (
                await admin.post(f"{DATABASES}/{database['id']}/phpmyadmin")
            ).status_code == 404

            extra = {"account_id": 1, "name": "tenant_extra", "db_user": "tenant_extra"}
            assert (await client.post(path, json=extra)).status_code == 409
            assert (
                await admin.post(DATABASES, json={**extra, "engine": "postgresql"})
            ).status_code == 409

            fake_agent.queue_result(PAIR)
            assert (
                await client.post(f"{path}/{database['id']}/reset-password")
            ).status_code == 200
            fake_agent.queue_result({"deleted": True})
            assert (await client.delete(f"{path}/{database['id']}")).status_code == 204
            assert (await client.get(path)).json() == []
            assert [call["op"] for call in fake_agent.calls] == [
                "postgresql.create",
                "postgresql.set_password",
                "postgresql.delete",
            ]

    asyncio.run(exercise())
    with Session(engine) as db:
        assert db.get_one(Database, 12).engine == "mariadb"
        assert db.get_one(Database, 13).engine == "postgresql"
        logs = db.scalars(
            select(AuditLog).where(AuditLog.action.in_(["db.create", "db.delete"]))
        ).all()
        assert len(logs) == 2 and all(
            log.details == {**CREATE, "engine": "postgresql"} for log in logs
        )


def test_remote_mysql_admin_toggle_checks_host_and_csrf(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    async def scenario() -> None:
        path = f"{DATABASES}/remote-mysql"
        async with fake_agent.serve(), browser(settings) as client:
            wrong_host = await client.put(
                f"https://{settings.panel_domain}{path}", json={"enabled": True}
            )
            no_csrf = await client.put(
                path, json={"enabled": True}, headers={CSRF_HEADER: ""}
            )
            assert wrong_host.status_code == no_csrf.status_code == 403
            assert not fake_agent.calls
            fake_agent.queue_result({"supported": True, "enabled": False})
            assert (await client.get(path)).json() == {
                "supported": True,
                "enabled": False,
            }
            for enabled in (True, False):
                fake_agent.queue_result({"supported": True, "enabled": enabled})
                assert (await client.put(path, json={"enabled": enabled})).json()[
                    "enabled"
                ] is enabled
            assert [call["op"] for call in fake_agent.calls] == [
                "db.remote_status",
                "db.remote_enable",
                "db.remote_enable",
            ]

    asyncio.run(scenario())
    with Session(engine) as db:
        entries = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "db.remote_enable")
            .order_by(AuditLog.id)
        ).all()
        assert [entry.details for entry in entries] == [
            {"enabled": True},
            {"enabled": False},
        ]


def test_remote_mysql_sources_are_scoped_normalized_and_limited(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Database(id=13, account_id=1, **PAIR))
    initial = {
        "enabled": True,
        "sources": [],
        "revision": 0,
        "host": None,
        "certificate": None,
        "used": 0,
    }

    async def scenario() -> None:
        path = f"https://{settings.panel_domain}/api/client/databases"
        own = f"{path}/13/remote-mysql"
        other = f"{path}/12/remote-mysql"
        auth_headers = headers("client")
        async with fake_agent.serve(), browser(settings) as client:
            assert (await client.get(other, headers=auth_headers)).status_code == 404
            denied = await client.put(
                other,
                headers=auth_headers,
                json={"source": "198.51.100.8", "add": False, "expected_revision": 0},
            )
            assert denied.status_code == 404
            for invalid in ("0.0.0.0/0", "127.0.0.1", "%", "2001:db8::/64"):
                response = await client.put(
                    own,
                    headers=auth_headers,
                    json={"source": invalid, "add": True, "expected_revision": 0},
                )
                assert response.status_code == 422
            assert not fake_agent.calls

            fake_agent.queue_result(initial)
            response = await client.get(own, headers=auth_headers)
            assert response.headers["cache-control"] == "no-store"
            assert response.json() == {**initial, "limit": 0, "can_add": False}
            fake_agent.queue_result(initial)
            response = await client.put(
                own,
                headers=auth_headers,
                json={"source": "198.51.100.8", "add": True, "expected_revision": 0},
            )
            assert response.status_code == 409

            with Session(engine) as db, db.begin():
                plan = db.get_one(Plan, 1)
                plan.allow_remote_mysql = True
                plan.max_remote_mysql_sources = 1
                revision = plan.revision

            fake_agent.queue_result({**initial, "used": 1})
            response = await client.put(
                own,
                headers=auth_headers,
                json={"source": "198.51.100.8", "add": True, "expected_revision": 0},
            )
            assert response.status_code == 409
            assert "per account" in response.json()["detail"]

            updated = {
                **initial,
                "sources": ["198.51.100.0/24"],
                "revision": 1,
                "host": "203.0.113.8",
                "certificate": "test certificate",
                "used": 1,
            }
            fake_agent.queue_result(initial)
            fake_agent.queue_result(updated)
            response = await client.put(
                own,
                headers=auth_headers,
                json={
                    "source": "::ffff:198.51.100.7/120",
                    "add": True,
                    "expected_revision": 0,
                },
            )
            assert response.json() == {**updated, "limit": 1, "can_add": False}
            call = fake_agent.calls[-1]
            assert call["op"] == "db.remote_set"
            assert call["params"] == {
                "user": "tenant",
                **PAIR,
                "source": "198.51.100.0/24",
                "add": True,
                "expected_revision": 0,
                "max_sources": 1,
                "dispatch_deadline_ns": call["params"]["dispatch_deadline_ns"],
            }

            fake_agent.queue_result(
                {"supported": True, "enabled": True, "accounts": {"tenant": 1}}
            )
            response = await client.patch(
                "/api/admin/plans/1",
                json={"revision": revision, "allow_remote_mysql": False},
            )
            assert response.status_code == 409
            assert fake_agent.calls[-1]["op"] == "db.remote_status"

            revoked = {**initial, "revision": 2}
            fake_agent.queue_result(updated)
            fake_agent.queue_result(revoked)
            response = await client.put(
                own,
                headers=auth_headers,
                json={
                    "source": "198.51.100.0/24",
                    "add": False,
                    "expected_revision": 1,
                },
            )
            assert response.json()["sources"] == []

            # The list is back to its original contents. An edit from a tab
            # that saw revision zero must still fail before dispatch.
            count = len(fake_agent.calls)
            fake_agent.queue_result(revoked)
            response = await client.put(
                own,
                headers=auth_headers,
                json={
                    "source": "203.0.113.25",
                    "add": True,
                    "expected_revision": 0,
                },
            )
            assert response.status_code == 409
            assert "sources changed" in response.json()["detail"]
            assert [call["op"] for call in fake_agent.calls[count:]] == [
                "db.remote_get"
            ]

    asyncio.run(scenario())
    with Session(engine) as db:
        entries = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "db.remote_set")
            .order_by(AuditLog.id)
        ).all()
        assert [entry.details for entry in entries] == [
            {"sources": ["198.51.100.0/24"]},
            {"sources": []},
        ]
        assert all(entry.user_id == 2 for entry in entries)


def test_remote_mysql_plan_upgrade_preserves_the_source_limit() -> None:
    terms = {
        "disk_mb": 512,
        "bandwidth_gb": 1,
        "dedicated_ips": 0,
        "max_sites": 1,
        "max_databases": 1,
        "is_public": True,
        "allow_remote_mysql": True,
        "max_remote_mysql_sources": 5,
    }
    current = Plan(id=1, **terms)
    upgrade = Plan(id=2, **terms)
    assert orders._eligible_upgrade(upgrade, current, 512, 0, 0)
    upgrade.max_remote_mysql_sources = 4
    assert not orders._eligible_upgrade(upgrade, current, 512, 0, 0)
    upgrade.max_remote_mysql_sources = 5
    upgrade.allow_remote_mysql = False
    assert not orders._eligible_upgrade(upgrade, current, 512, 0, 0)


@pytest.mark.parametrize(
    ("listing", "result"),
    [
        ("", True),
        ("LISTEN 0 80 127.0.0.1:3306 0.0.0.0:*", True),
        ("LISTEN 0 80 [::1]:3306 [::]:*", True),
        ("LISTEN 0 80 [2001:db8::1]:3306 [::]:*", None),
        ("LISTEN 0 80 *:3306 *:*", None),
        ("unexpected output", False),
    ],
)
def test_doctor_checks_mysql_listener(
    monkeypatch: pytest.MonkeyPatch, listing: str, result: bool | None
) -> None:
    def run(*argv: str) -> str:
        assert argv[0] == "/usr/bin/ss"
        assert argv[-1] == "sport = :3306"
        return listing

    monkeypatch.setattr(doctor, "_run", run)
    assert doctor._mysql_listener()[1] is result
