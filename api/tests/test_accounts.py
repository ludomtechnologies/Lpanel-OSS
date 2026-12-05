import asyncio
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from alembic import command
from conftest import FakeAgent
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.types import Message, Scope

from lpanel.agent import AgentClient, AgentConnectionError
from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate, migration_config
from lpanel.main import create_app
from lpanel.middleware import ACCOUNT_BODY_LIMIT
from lpanel.models import (
    Account,
    AccountIdSequence,
    AuditLog,
    Database,
    Job,
    PendingAccountCreate,
    Plan,
    Site,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth

ACCOUNTS = "/api/admin/accounts"
ACCOUNT = {"owner_user_id": 2, "plan_id": 1, "username": "tenant"}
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
            ]
        )
        for plan_id, slug, disk_mb in [(1, "starter", 512), (2, "plus", 1024)]:
            db.add(
                Plan(
                    id=plan_id,
                    slug=slug,
                    name=slug,
                    description="",
                    price_cents=0,
                    currency="USD",
                    period="monthly",
                    disk_mb=disk_mb,
                    bandwidth_gb=1,
                    max_sites=1,
                    max_databases=1,
                )
            )
        db.flush()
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
async def browser(settings: Settings) -> AsyncIterator[AsyncClient]:
    async with AsyncClient(
        transport=ASGITransport(app=create_app(settings), client=("192.0.2.1", 50000)),
        base_url=f"https://{settings.admin_domain}",
        headers=ADMIN_HEADERS,
    ) as client:
        yield client


def test_restricted_license_blocks_accounts_creation(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    settings.license_dev = "0"

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(ACCOUNTS, json=ACCOUNT)
            assert response.status_code == 402
            assert response.json()["code"] == "license_restricted"

    asyncio.run(exercise())
    assert fake_agent.calls == []


def test_percona_account_username_leaves_room_for_database_suffixes(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    settings.mysql_provider = "percona"

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(
                ACCOUNTS, json={**ACCOUNT, "username": "longhostinglogin"}
            )
            assert response.status_code == 422
            assert "15 characters" in response.json()["detail"]

    asyncio.run(exercise())
    assert fake_agent.calls == []


def test_account_id_exhaustion_never_provisions_unix_account(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.get_one(AccountIdSequence, 1).last_id = 2**63 - 1

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.post(ACCOUNTS, json=ACCOUNT)
            assert response.status_code == 409, response.text
            assert "No more account IDs" in response.json()["detail"]

    asyncio.run(exercise())
    assert not fake_agent.calls


def test_account_lifecycle(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    fake_agent.queue_result({"user": "tenant", "disk_mb": 512, "quota_enforced": False})
    fake_agent.queue_result({"user": "tenant", "suspended": True})
    fake_agent.queue_result({"user": "tenant", "suspended": False})
    fake_agent.queue_result({"user": "tenant", "deleted": True})

    async def exercise() -> int:
        async with fake_agent.serve(), browser(settings) as client:
            assert (await client.get(ACCOUNTS)).json() == []
            created = await client.post(ACCOUNTS, json=ACCOUNT)
            assert created.status_code == 201, created.text
            account = created.json()
            account_id = account["id"]
            path = f"{ACCOUNTS}/{account_id}"
            assert account == {
                **ACCOUNT,
                "id": account_id,
                "status": "active",
                "created_at": account["created_at"],
                "database_quota": None,
            }
            assert (await client.get(ACCOUNTS)).json() == [account]
            assert (await client.get(path)).json() == account
            assert (await client.post(ACCOUNTS, json=ACCOUNT)).status_code == 409

            patched = await client.patch(path, json={"plan_id": 2})
            assert patched.status_code == 200
            assert patched.json() == {**account, "plan_id": 2}
            assert (await client.post(f"{path}/suspend")).json()[
                "status"
            ] == "suspended"
            assert (await client.post(f"{path}/unsuspend")).json()["status"] == "active"

            with Session(engine) as db, db.begin():
                db.add(Job(kind="test.job", params={}, account_id=account_id))
            deleted = await client.delete(path)
            assert deleted.status_code == 204
            assert not deleted.content
            assert (await client.get(path)).status_code == 404
            assert (await client.delete(path)).status_code == 404
            return int(account_id)

    account_id = asyncio.run(exercise())
    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("account.create", {"user": "tenant", "disk_mb": 512}),
        ("account.suspend", {"user": "tenant"}),
        ("account.unsuspend", {"user": "tenant"}),
        ("account.delete", {"user": "tenant"}),
    ]
    with Session(engine) as db:
        entries = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [entry.action for entry in entries] == [
            "account.create_requested",
            "account.create",
            "account.update",
            "account.suspend_requested",
            "account.suspend",
            "account.unsuspend_requested",
            "account.unsuspend",
            "account.delete_requested",
            "account.delete",
        ]
        assert all(
            (entry.target, entry.user_id, entry.ip)
            == (f"account:{account_id}", 1, "192.0.2.1")
            for entry in entries
        )
        assert entries[2].details == {"previous_plan_id": 1, "plan_id": 2}
        assert db.scalars(select(Job)).one().account_id is None


@pytest.mark.parametrize(
    ("op", "initial_status"),
    [
        ("create", None),
        ("suspend", "active"),
        ("unsuspend", "suspended"),
        ("delete", "active"),
    ],
)
def test_agent_failure_keeps_audit_intent(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    op: str,
    initial_status: str | None,
) -> None:
    if initial_status is not None:
        with Session(engine) as db, db.begin():
            db.add(Account(id=1, **ACCOUNT, status=initial_status))
    fake_agent.queue_error("command_failed", "private details from host command")

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            if op == "create":
                response = await client.post(ACCOUNTS, json=ACCOUNT)
            elif op == "delete":
                response = await client.delete(f"{ACCOUNTS}/1")
            else:
                response = await client.post(f"{ACCOUNTS}/1/{op}")
            assert response.status_code == 502
            assert "private details" not in response.text

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [f"account.{op}"]
    with Session(engine) as db:
        account = db.get(Account, 1)
        expected_status = "deleting" if op == "delete" else initial_status
        assert (account.lifecycle_status if account else None) == expected_status
        assert db.scalars(select(AuditLog.action)).one() == f"account.{op}_requested"


@pytest.mark.parametrize("was_pending", [False, True])
def test_delete_before_dispatch_preserves_previous_state(
    settings: Settings,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    was_pending: bool,
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, deletion_pending=was_pending, **ACCOUNT))

    async def unavailable(*args: object, **kwargs: object) -> None:
        raise AgentConnectionError("Agent unavailable.", before_dispatch=True)

    monkeypatch.setattr(AgentClient, "call", unavailable)

    async def exercise() -> None:
        async with browser(settings) as client:
            assert (await client.delete(f"{ACCOUNTS}/1")).status_code == 503

    asyncio.run(exercise())
    with Session(engine) as db:
        assert db.get_one(Account, 1).deletion_pending is was_pending


def test_delete_can_resume_after_the_agent_loses_its_reply(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, **ACCOUNT))
    fake_agent.queue_response(b"")
    fake_agent.queue_error("not_found", "managed hosting account not found")

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            path = f"{ACCOUNTS}/1"
            assert (await client.delete(path)).status_code == 503
            assert (await client.get(path)).json()["status"] == "deleting"
            assert (await client.delete(path)).status_code == 204
            assert (await client.get(path)).status_code == 404

    asyncio.run(exercise())
    with Session(engine) as db:
        assert db.scalars(select(AuditLog.action).order_by(AuditLog.id)).all() == [
            "account.delete_requested",
            "account.delete_requested",
            "account.delete",
        ]


@pytest.mark.parametrize(
    ("status", "was_pending"), [("active", False), ("suspended", True)]
)
def test_preflight_delete_refusal_restores_account_availability(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    status: str,
    was_pending: bool,
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, **ACCOUNT, status=status, deletion_pending=was_pending))
    fake_agent.queue_error("account_delete_refused", "account still has hosted sites")
    fake_agent.queue_result({"user": "tenant", "suspended": True})
    fake_agent.queue_result({"user": "tenant", "suspended": False})

    async def exercise() -> None:
        path = f"{ACCOUNTS}/1"
        async with fake_agent.serve(), browser(settings) as client:
            response = await client.delete(path)
            assert response.status_code == 409
            assert response.json() == {"detail": "account still has hosted sites"}
            assert (await client.get(path)).json()["status"] == status
            with Session(engine) as db:
                entry = db.scalars(select(AuditLog)).one()
                assert (entry.action, entry.target, entry.details) == (
                    "account.delete_requested",
                    "account:1",
                    {"username": "tenant"},
                )

            patched = await client.patch(path, json={"plan_id": 2})
            assert patched.status_code == 200
            assert patched.json()["plan_id"] == 2
            assert patched.json()["status"] == status
            assert (await client.post(f"{path}/suspend")).json()[
                "status"
            ] == "suspended"
            assert (await client.post(f"{path}/unsuspend")).json()["status"] == "active"

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "account.delete",
        "account.suspend",
        "account.unsuspend",
    ]


@pytest.mark.parametrize(
    "message",
    [
        "account deleted; retry account.delete to finish home cleanup",
        "account still has hosted sites",
    ],
)
def test_unclassified_delete_conflict_keeps_account_pending_until_retry(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, message: str
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, **ACCOUNT))
    fake_agent.queue_error("conflict", message)
    fake_agent.queue_result({"user": "tenant", "deleted": False})
    fake_agent.queue_result({"user": "tenant", "deleted": True})

    async def exercise() -> None:
        path = f"{ACCOUNTS}/1"
        async with fake_agent.serve():
            async with browser(settings) as client:
                assert (await client.delete(path)).status_code == 409

            # Open a new app to verify the pending state is durable.
            async with browser(settings) as client:
                assert (await client.get(path)).json()["status"] == "deleting"
                assert (await client.get(ACCOUNTS)).json()[0]["status"] == "deleting"
                assert (
                    await client.patch(path, json={"plan_id": 2})
                ).status_code == 409
                assert (await client.post(f"{path}/suspend")).status_code == 409
                assert (await client.post(f"{path}/unsuspend")).status_code == 409
                assert (await client.post(ACCOUNTS, json=ACCOUNT)).status_code == 409
                with Session(engine) as db:
                    entry = db.scalars(select(AuditLog)).one()
                    assert (entry.action, entry.target, entry.details) == (
                        "account.delete_requested",
                        "account:1",
                        {"username": "tenant"},
                    )
                    assert (entry.user_id, entry.ip) == (1, "192.0.2.1")
                assert (await client.delete(path)).status_code == 502
                assert (await client.get(path)).json()["status"] == "deleting"
                assert (await client.delete(path)).status_code == 204
                assert (await client.get(path)).status_code == 404

    asyncio.run(exercise())
    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("account.delete", {"user": "tenant"})
    ] * 3
    with Session(engine) as db:
        assert db.scalars(select(AuditLog.action).order_by(AuditLog.id)).all() == [
            "account.delete_requested",
            "account.delete_requested",
            "account.delete_requested",
            "account.delete",
        ]


def test_migration_reserves_existing_account_ids_for_stale_delete_requests(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    old_id = 17
    with engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0004")
        connection.exec_driver_sql(
            "INSERT INTO accounts (id, owner_user_id, plan_id, username) VALUES (?, ?, ?, ?)",
            (old_id, ACCOUNT["owner_user_id"], ACCOUNT["plan_id"], ACCOUNT["username"]),
        )
    migrate(settings.db_url)

    fake_agent.queue_result({"user": "tenant", "deleted": True})
    fake_agent.queue_result(
        {"user": "replacement", "disk_mb": 512, "quota_enforced": False}
    )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            old_path = f"{ACCOUNTS}/{old_id}"
            old_account = (await client.get(old_path)).json()
            assert (old_account["username"], old_account["status"]) == (
                "tenant",
                "active",
            )
            assert (await client.delete(old_path)).status_code == 204
            created = await client.post(
                ACCOUNTS, json=ACCOUNT | {"username": "replacement"}
            )
            assert created.status_code == 201
            assert created.json()["id"] > old_id
            assert (await client.delete(old_path)).status_code == 404
            assert (await client.get(ACCOUNTS)).json() == [created.json()]

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "account.delete",
        "account.create",
    ]


@pytest.mark.parametrize("op", ["create", "delete", "suspend", "unsuspend"])
def test_account_audit_failure_prevents_agent_changes(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, op: str
) -> None:
    if op != "create":
        with Session(engine) as db, db.begin():
            db.add(Account(id=1, **ACCOUNT))
    with engine.begin() as connection:
        connection.exec_driver_sql(f"""
            CREATE TRIGGER reject_account_audit BEFORE INSERT ON audit_log
            WHEN NEW.action = 'account.{op}_requested'
            BEGIN SELECT RAISE(ABORT, 'audit insert failed'); END
        """)

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            with pytest.raises(IntegrityError):
                if op == "create":
                    await client.post(ACCOUNTS, json=ACCOUNT)
                elif op == "delete":
                    await client.delete(f"{ACCOUNTS}/1")
                else:
                    await client.post(f"{ACCOUNTS}/1/{op}")
            if op == "create":
                assert (await client.get(ACCOUNTS)).json() == []
            else:
                assert (await client.get(f"{ACCOUNTS}/1")).json()["status"] == "active"

    asyncio.run(exercise())
    assert fake_agent.calls == []


@pytest.mark.parametrize("resource", ["site", "database"])
def test_account_delete_refuses_hosted_resources(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, resource: str
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, **ACCOUNT))
        db.flush()
        if resource == "site":
            db.add(Site(account_id=1, domain="tenant.example.test", php_version="8.3"))
        else:
            db.add(Database(account_id=1, name="tenant_db", db_user="tenant_db"))

    async def exercise() -> None:
        async with browser(settings) as client:
            assert (await client.delete(f"{ACCOUNTS}/1")).status_code == 409
            assert (await client.get(f"{ACCOUNTS}/1")).status_code == 200

    asyncio.run(exercise())
    assert fake_agent.calls == []
    with Session(engine) as db:
        assert db.scalar(select(AuditLog)) is None


def test_account_routes_enforce_admin_host_role_and_csrf(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with browser(settings) as client:
            client.headers.clear()
            for method, path, body in [
                ("GET", ACCOUNTS, None),
                ("GET", f"{ACCOUNTS}/1", None),
                ("POST", ACCOUNTS, ACCOUNT),
                ("PATCH", f"{ACCOUNTS}/1", {"plan_id": 2}),
                ("DELETE", f"{ACCOUNTS}/1", None),
                ("POST", f"{ACCOUNTS}/1/suspend", None),
                ("POST", f"{ACCOUNTS}/1/unsuspend", None),
            ]:
                assert (
                    await client.request(method, path, json=body)
                ).status_code == 401
                for headers, expected_status in [
                    (CLIENT_HEADERS, 401),
                    ({**ADMIN_HEADERS, "Host": settings.panel_domain}, 403),
                    ({**CLIENT_HEADERS, "Host": settings.panel_domain}, 403),
                ]:
                    response = await client.request(
                        method, path, headers=headers, json=body
                    )
                    assert response.status_code == expected_status
                if method != "GET":
                    response = await client.request(
                        method,
                        path,
                        headers={"Cookie": ADMIN_HEADERS["Cookie"]},
                        json=body,
                    )
                    assert response.status_code == 403

    asyncio.run(exercise())
    assert fake_agent.calls == []
    with Session(engine) as db:
        assert db.scalar(select(AuditLog)) is None


@pytest.mark.parametrize(
    "method,path", [("POST", ACCOUNTS), ("PATCH", f"{ACCOUNTS}/1")]
)
@pytest.mark.parametrize("content_length", [None, ACCOUNT_BODY_LIMIT + 1, 1])
def test_account_body_limit_rejects_before_routing(
    settings: Settings, method: str, path: str, content_length: int | None
) -> None:
    headers = [
        (b"host", settings.admin_domain.encode()),
        (b"content-type", b"application/json"),
    ]
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    scope: Scope = {"type": "http", "method": method, "path": path, "headers": headers}
    chunks = iter((b"x" * ACCOUNT_BODY_LIMIT, b"x"))
    reads = 0
    messages: list[Message] = []

    async def receive() -> Message:
        nonlocal reads
        reads += 1
        return {"type": "http.request", "body": next(chunks), "more_body": True}

    async def send(message: Message) -> None:
        messages.append(message)

    asyncio.run(create_app(settings)(scope, receive, send))
    assert reads == (0 if content_length == ACCOUNT_BODY_LIMIT + 1 else 2)
    assert messages[0]["status"] == 413
    assert b"x" * 16 not in messages[1]["body"]


def test_account_body_limit_accepts_exact_limit(
    settings: Settings, engine: Engine
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, **ACCOUNT))

    async def exercise() -> None:
        async with browser(settings) as client:
            body = b'{"plan_id":2}'
            response = await client.patch(
                f"{ACCOUNTS}/1",
                content=body.ljust(ACCOUNT_BODY_LIMIT),
                headers={"Content-Type": "application/json"},
            )
            assert response.status_code == 200, response.text
            assert response.json()["plan_id"] == 2

    asyncio.run(exercise())


@pytest.mark.parametrize("op", ["create", "delete", "suspend", "unsuspend"])
def test_slow_account_rpc_allows_login_but_blocks_conflicting_mutations(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    op: str,
) -> None:
    password = "admin password"
    with Session(engine) as db, db.begin():
        admin = db.get(User, 1)
        assert admin is not None
        admin.password_hash = auth.password_hasher.hash(password)
        db.add(Account(id=2, **(ACCOUNT | {"username": "other"})))
        if op != "create":
            db.add(
                Account(
                    id=1,
                    **ACCOUNT,
                    status="suspended" if op == "unsuspend" else "active",
                )
            )
    fake_agent.queue_result(
        {"user": "tenant", "deleted": True, "suspended": op == "suspend"}
    )

    async def exercise() -> None:
        entered_rpc = asyncio.Event()
        release_rpc = asyncio.Event()
        handle_connection = fake_agent._handle_connection

        async def pause_rpc(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            entered_rpc.set()
            await release_rpc.wait()
            await handle_connection(reader, writer)

        monkeypatch.setattr(fake_agent, "_handle_connection", pause_rpc)

        async def compete() -> None:
            async with browser(settings) as login_client:
                login = await login_client.post(
                    "/api/auth/login",
                    json={"identifier": "admin", "password": password},
                    headers={"Cookie": f"{CSRF_COOKIE}=admin-csrf"},
                )
                assert login.status_code == 200, login.text
            # A distinct app instance must share the username lock.
            async with browser(settings) as peer:
                if op == "create":
                    same_account = await peer.post(ACCOUNTS, json=ACCOUNT)
                else:
                    same_account = await peer.patch(
                        f"{ACCOUNTS}/1", json={"plan_id": 2}
                    )
                assert same_account.status_code == 409, same_account.text
                assert "in progress" in same_account.text
                assert (
                    await peer.patch(f"{ACCOUNTS}/2", json={"plan_id": 2})
                ).status_code == 200

        async with fake_agent.serve(), browser(settings) as client:
            path = f"{ACCOUNTS}/1"
            if op == "create":
                request = asyncio.create_task(client.post(ACCOUNTS, json=ACCOUNT))
            elif op == "delete":
                request = asyncio.create_task(client.delete(path))
            else:
                request = asyncio.create_task(client.post(f"{path}/{op}"))
            competing = None
            try:
                await asyncio.wait_for(entered_rpc.wait(), timeout=5)
                competing = asyncio.create_task(compete())
                done, _ = await asyncio.wait([competing], timeout=5)
                assert done, "Login or an account mutation waited for the agent RPC."
                competing.result()
                if op == "delete":
                    assert (await client.get(path)).json()["status"] == "deleting"
                    with Session(engine) as db:
                        intent = db.scalars(
                            select(AuditLog).where(
                                AuditLog.action == "account.delete_requested"
                            )
                        ).one()
                        assert (intent.user_id, intent.ip) == (1, "192.0.2.1")
            finally:
                release_rpc.set()
                response = await request
                if competing is not None:
                    await asyncio.gather(competing, return_exceptions=True)
            assert response.status_code == {"create": 201, "delete": 204}.get(
                op, 200
            ), response.text

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [f"account.{op}"]


def test_account_validation_and_concurrent_create(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    fake_agent.queue_error("validation", "username: reserved account name")
    fake_agent.queue_result({"user": "tenant", "disk_mb": 512, "quota_enforced": False})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            for override, expected_status in [
                ({"plan_id": 999}, 404),
                ({"plan_id": 2**63}, 422),
                ({"owner_user_id": 1}, 422),
                ({"owner_user_id": 999}, 422),
                ({"username": "tenant/../x"}, 422),
                ({"status": "suspended"}, 422),
                ({"username": "root"}, 422),
            ]:
                response = await client.post(ACCOUNTS, json=ACCOUNT | override)
                assert response.status_code == expected_status
            assert (await client.get(ACCOUNTS)).json() == []

            responses = await asyncio.gather(
                client.post(ACCOUNTS, json=ACCOUNT), client.post(ACCOUNTS, json=ACCOUNT)
            )
            assert sorted(response.status_code for response in responses) == [201, 409]
            account = (await client.get(ACCOUNTS)).json()[0]
            path = f"{ACCOUNTS}/{account['id']}"
            assert (await client.patch(path, json={"plan_id": 999})).status_code == 404
            assert (
                await client.patch(path, json={"plan_id": 2, "username": "other"})
            ).status_code == 422
            assert (await client.get(path)).json() == account

    asyncio.run(exercise())
    assert [call["params"]["user"] for call in fake_agent.calls] == ["root", "tenant"]
    with Session(engine) as db:
        assert db.scalars(select(AuditLog.action).order_by(AuditLog.id)).all() == [
            "account.create_requested",
            "account.create_requested",
            "account.create",
        ]


@pytest.mark.parametrize("legacy_intent", [False, True])
def test_account_create_retry_preserves_owner_and_quota(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, legacy_intent: bool
) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            User(
                id=3,
                email="other@example.test",
                name="Other",
                role="client",
                password_hash="unused",
            )
        )

    if legacy_intent:
        with engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0008")
            connection.exec_driver_sql(
                """
                INSERT INTO audit_log (action, target, details)
                VALUES ('account.create_requested', 'account:1',
                        '{"username":"tenant","owner_user_id":2,"plan_id":1}')
                """
            )
            connection.exec_driver_sql("UPDATE account_id_sequence SET last_id = 1")
        migrate(settings.db_url)
    else:
        # The fake consumes the request and disconnects before sending a reply.
        fake_agent.queue_response(b"")
    fake_agent.queue_result({"user": "tenant", "disk_mb": 512, "quota_enforced": False})

    async def exercise() -> None:
        async with fake_agent.serve():
            if not legacy_intent:
                async with browser(settings) as client:
                    assert (
                        await client.post(ACCOUNTS, json=ACCOUNT)
                    ).status_code == 503
            with Session(engine) as db, db.begin():
                intent = db.get(PendingAccountCreate, "tenant")
                assert intent is not None
                assert (
                    intent.account_id,
                    intent.owner_user_id,
                    intent.plan_id,
                    intent.disk_mb,
                ) == (1, 2, 1, 512)
                plan = db.get(Plan, 1)
                assert plan is not None
                plan.disk_mb = 2048
            async with browser(settings) as client:
                for change in ({"owner_user_id": 3}, {"plan_id": 2}):
                    response = await client.post(ACCOUNTS, json=ACCOUNT | change)
                    assert response.status_code == 409
                assert (await client.get(ACCOUNTS)).json() == []
                response = await client.post(ACCOUNTS, json=ACCOUNT)
                assert response.status_code == 201
                assert response.json()["owner_user_id"] == 2
                assert response.json()["id"] == 1

    asyncio.run(exercise())
    assert [call["params"] for call in fake_agent.calls] == [
        {"user": "tenant", "disk_mb": 512}
    ] * (1 if legacy_intent else 2)
    with Session(engine) as db:
        assert db.get(PendingAccountCreate, "tenant") is None
