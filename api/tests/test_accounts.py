import asyncio
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from conftest import FakeAgent
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.types import Message, Scope

from lpanel.agent import AgentClient, AgentConnectionError, AgentProtocolError
from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate, migration_config, migration_transaction
from lpanel.main import create_app
from lpanel.middleware import ACCOUNT_BODY_LIMIT
from lpanel.models import (
    Account,
    AccountIdSequence,
    AuditLog,
    Database,
    Job,
    NotificationDelivery,
    OutboxEmail,
    PendingAccountCreate,
    Plan,
    Reseller,
    Site,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import accounts, auth, database_quota, resellers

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
    owner_id = 2**53 + 1
    with Session(engine) as db, db.begin():
        db.add(
            User(
                id=owner_id,
                email="owner@example.test",
                name="Owner",
                role="client",
                password_hash="unused",
            )
        )
    request = ACCOUNT | {"owner_user_id": str(owner_id)}
    fake_agent.queue_result({"user": "tenant", "disk_mb": 512, "quota_enforced": False})
    fake_agent.queue_result({"user": "tenant", "suspended": True})
    fake_agent.queue_result({"user": "tenant", "suspended": False})
    fake_agent.queue_result({"user": "tenant", "deleted": True})

    async def exercise() -> int:
        async with fake_agent.serve(), browser(settings) as client:
            assert (await client.get(ACCOUNTS)).json() == []
            created = await client.post(ACCOUNTS, json=request)
            assert created.status_code == 201, created.text
            account = created.json()
            account_id = account["id"]
            path = f"{ACCOUNTS}/{account_id}"
            assert account == {
                **ACCOUNT,
                "owner_user_id": owner_id,
                "id": account_id,
                "status": "active",
                "created_at": account["created_at"],
                "database_quota": None,
                "hosting_quota": None,
                "dedicated_ip": None,
            }
            assert (await client.get(ACCOUNTS)).json() == [account]
            assert (await client.get(path)).json() == account
            assert (await client.post(ACCOUNTS, json=request)).status_code == 409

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
    with migration_transaction(engine) as connection:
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
        with migration_transaction(engine) as connection:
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


def test_dedicated_ip_requires_admin_pool_plan_and_exclusive_assignment(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    settings.dedicated_ips = "2001:0DB8:0:0:0:0:0:0011 2001:db8::12"
    settings.public_ip = "2001:0db8:0:0:0:0:0:12"
    with Session(engine) as db, db.begin():
        db.get_one(Plan, 1).dedicated_ips = 1
        db.add_all(
            [
                Account(id=1, username="tenant", owner_user_id=2, plan_id=1),
                Account(id=2, username="second", owner_user_id=2, plan_id=1),
            ]
        )

    fake_agent.queue_result(
        {
            "file_bytes": 0,
            "inodes": 0,
            "filesystem_enforced": True,
            "bandwidth_bytes": 0,
            "bandwidth_month": datetime.now(UTC).strftime("%Y-%m"),
            "bandwidth_blocked": False,
            "bandwidth_pending": False,
            "dedicated_ip": None,
        }
    )

    def refresh_release() -> None:
        with Session(engine) as db:
            database_quota.refresh_hosting(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "",
                1,
            )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            first = f"{ACCOUNTS}/1"
            second = f"{ACCOUNTS}/2"
            for ip in ("2001:db8::12", "2001:db8::13", "127.0.0.1", "fe80::1%eth0"):
                assert (
                    await client.patch(first, json={"dedicated_ip": ip})
                ).status_code == 422
            assignment = {"dedicated_ip": "2001:db8::11"}
            assert (
                await client.patch(first, json=assignment, headers=CLIENT_HEADERS)
            ).status_code == 401
            panel_host = f"https://{settings.panel_domain}{first}"
            assert (await client.patch(panel_host, json=assignment)).status_code == 403
            assigned = await client.patch(first, json=assignment)
            assert assigned.status_code == 200, assigned.text
            assert assigned.json()["dedicated_ip"] == assignment["dedicated_ip"]
            assert (await client.patch(second, json=assignment)).status_code == 409
            assert (await client.patch(first, json={"plan_id": 2})).status_code == 409
            assert (
                await client.patch(
                    "/api/admin/plans/1", json={"dedicated_ips": 0, "revision": 0}
                )
            ).status_code == 409
            assert (
                await client.patch(first, json={"dedicated_ip": None})
            ).status_code == 200
            assert (await client.patch(second, json=assignment)).status_code == 409
            await asyncio.to_thread(refresh_release)
            assert (await client.patch(second, json=assignment)).status_code == 200

    asyncio.run(exercise())
    with Session(engine) as db:
        assert not db.get_one(Account, 1).dedicated_ip
        assert db.get_one(Account, 2).dedicated_ip == "2001:db8::11"
        assert (
            db.scalars(select(AuditLog).where(AuditLog.action == "account.update"))
            .all()[-1]
            .details["dedicated_ip"]
            == "2001:db8::11"
        )


def test_dedicated_ip_reassignment_waits_for_agent_release(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    first_ip, second_ip, uncertain_ip = ("192.0.2.11", "192.0.2.12", "192.0.2.13")
    settings.dedicated_ips = f"{first_ip} {second_ip} {uncertain_ip}"
    with Session(engine) as db, db.begin():
        db.get_one(Plan, 1).dedicated_ips = 1
        db.add_all(
            [
                Account(
                    id=1,
                    username="tenant",
                    owner_user_id=2,
                    plan_id=1,
                    dedicated_ip=first_ip,
                ),
                Account(
                    id=2,
                    username="second",
                    owner_user_id=2,
                    plan_id=1,
                    dedicated_ip=second_ip,
                ),
            ]
        )

    reading = {
        "file_bytes": 0,
        "inodes": 0,
        "filesystem_enforced": True,
        "bandwidth_bytes": 0,
        "bandwidth_month": datetime.now(UTC).strftime("%Y-%m"),
        "bandwidth_blocked": False,
        "bandwidth_pending": False,
    }
    fake_agent.queue_result({**reading, "dedicated_ip": first_ip})
    fake_agent.queue_result({**reading, "dedicated_ip": second_ip})
    fake_agent.queue_result({})  # The third address could have been applied.
    fake_agent.queue_result(
        {
            **reading,
            "dedicated_ip": None,
            "file_bytes": 123,
            "bandwidth_bytes": 456,
            "resource_limits_error": "account slice: configured limits did not take effect",
        }
    )
    fake_agent.queue_result({**reading, "dedicated_ip": first_ip})

    def refresh(account_id: int) -> None:
        with Session(engine) as db:
            database_quota.refresh_hosting(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "",
                account_id,
            )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:

            async def assign(account_id: int, ip: str | None) -> int:
                response = await client.patch(
                    f"{ACCOUNTS}/{account_id}", json={"dedicated_ip": ip}
                )
                return response.status_code

            await asyncio.to_thread(refresh, 1)
            await asyncio.to_thread(refresh, 2)
            for account_id, address in ((1, second_ip), (2, first_ip)):
                swap = await client.patch(
                    f"{ACCOUNTS}/{account_id}", json={"dedicated_ip": address}
                )
                assert (
                    swap.status_code == 409
                    and "assigned or awaiting release" in swap.text
                )
            assert await assign(1, uncertain_ip) == 200
            assert await assign(2, first_ip) == 409
            with pytest.raises(AgentProtocolError):
                await asyncio.to_thread(refresh, 1)
            assert await assign(1, None) == 200
            assert await assign(2, uncertain_ip) == 409
            assert await assign(2, first_ip) == 409
            with Session(engine) as db, db.begin():
                account = db.get_one(Account, 1)
                assert account.hosting_quota_dispatch is not None
                account.hosting_quota_dispatch = {
                    **account.hosting_quota_dispatch,
                    "deadline_ns": 1,
                }
            await asyncio.to_thread(refresh, 1)
            with Session(engine) as db:
                account = db.get_one(Account, 1)
                assert account.hosting_quota_dispatch is None
                assert account.hosting_quota is not None
                assert account.hosting_quota["file_bytes"] == 123
                assert account.hosting_quota["bandwidth_bytes"] == 456
                assert account.hosting_quota["resource_errors"] == {
                    "limits": "account slice: configured limits did not take effect"
                }
            assert await assign(2, first_ip) == 200
            assert await assign(1, second_ip) == 409
            await asyncio.to_thread(refresh, 2)
            assert await assign(1, second_ip) == 200

    asyncio.run(exercise())
    assert [call["params"]["dedicated_ip"] for call in fake_agent.calls] == [
        first_ip,
        second_ip,
        uncertain_ip,
        None,
        first_ip,
    ]


def test_inode_quota_is_sent_at_provisioning(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.get_one(Plan, 1).inode_limit = 12_345
    fake_agent.queue_result({"user": "tenant"})

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            created = await client.post(ACCOUNTS, json=ACCOUNT)
            assert created.status_code == 201, created.text

    asyncio.run(exercise())
    assert fake_agent.calls[0]["params"] == {
        "user": "tenant",
        "disk_mb": 512,
        "inode_limit": 12_345,
    }


def test_account_hosting_quota_alerts_and_current_month_usage(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.get_one(Plan, 1).inode_limit = 100
        db.get_one(User, 2).email_verified_at = auth.utcnow()
        db.add(Account(id=1, plan_id=1, owner_user_id=2, username="tenant"))
        db.add(
            User(
                id=3,
                email="unrelated@example.test",
                name="Other",
                role="client",
                password_hash="unused",
            )
        )
        db.flush()
        db.add(Account(id=2, plan_id=1, owner_user_id=3, username="otheruser"))

    month = datetime.now(UTC).strftime("%Y-%m")
    reading = {
        "file_bytes": 1024,
        "inodes": 100,
        "filesystem_enforced": True,
        "bandwidth_bytes": 2 * 10**9,
        "bandwidth_month": month,
        "bandwidth_blocked": True,
        "bandwidth_pending": False,
        "dedicated_ip": None,
    }
    for value in (reading, reading, {**reading, "inodes": None}):
        fake_agent.queue_result(value)

    def refresh() -> None:
        with Session(engine) as db:
            database_quota.refresh_hosting(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "admin@example.test",
                1,
            )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            for _ in range(3):
                await asyncio.to_thread(refresh)
            view = (await client.get(f"{ACCOUNTS}/1")).json()["hosting_quota"]
            assert view["filesystem_enforced"]
            assert view["inode_limit"] == 100
            panel = await client.get(
                f"https://{settings.panel_domain}/api/client/accounts",
                headers=CLIENT_HEADERS,
            )
            assert panel.status_code == 200, panel.text
            [owned] = panel.json()
            assert owned["username"] == "tenant"
            assert owned["bandwidth_used_gb"] == 2

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["account.sync_quota"] * 3
    with Session(engine) as db:
        rows = db.scalars(
            select(OutboxEmail).where(OutboxEmail.template == "hosting_quota_reached")
        ).all()
        assert {row.to for row in rows} == {"admin@example.test", "client@example.test"}
        assert len(rows) == 2
        assert {row.context["resources"] for row in rows} == {"bandwidth"}
        deliveries = db.scalars(select(NotificationDelivery)).all()
        assert {(row.kind, row.user_id) for row in deliveries} == {
            ("inode_quota", 1),
            ("inode_quota", 2),
        }
        assert len(deliveries) == 2


def test_concurrent_account_creation_cannot_overcommit_the_reseller(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            User(
                id=3,
                name="Reseller",
                email="reseller@example.test",
                role="reseller",
                password_hash="unused",
            )
        )
        db.flush()
        db.add(
            Reseller(
                user_id=3,
                can_manage_clients=True,
                can_manage_plans=True,
                max_clients=1,
                max_plans=1,
                disk_mb=512,
                bandwidth_gb=1,
                max_sites=1,
                max_databases=1,
            )
        )
        db.flush()
        owner = db.get_one(User, 2)
        owner.reseller_id = 3
        owner.email_verified_at = auth.utcnow()

    async def exercise() -> None:
        # Keep the first account's reservation around while another request
        # competes for the reseller's last allocation.
        waiting = asyncio.Event()
        release = asyncio.Event()

        async def reply() -> dict:
            waiting.set()
            await release.wait()
            return {"ok": True, "result": {"user": "tenant"}}

        fake_agent.queue_response(reply())
        async with fake_agent.serve(), browser(settings) as client:
            first = asyncio.create_task(client.post(ACCOUNTS, json=ACCOUNT))
            await asyncio.wait_for(waiting.wait(), 10)
            try:
                response = await client.post(
                    ACCOUNTS, json={**ACCOUNT, "username": "extra"}
                )
                assert response.status_code == 409, response.text
            finally:
                release.set()
                completed = await first
            assert completed.status_code == 201, completed.text

    asyncio.run(exercise())
    assert len(fake_agent.calls) == 1


@pytest.mark.parametrize("change", ["plan_edit", "plan_swap"])
def test_reseller_capacity_stays_reserved_until_quota_reduction_is_confirmed(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, change: str
) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            User(
                id=3,
                name="Reseller",
                role="reseller",
                email="reseller@example.test",
                password_hash="unused",
            )
        )
        db.flush()
        db.add(
            Reseller(
                user_id=3,
                can_manage_clients=True,
                can_manage_plans=True,
                max_clients=1,
                max_plans=2,
                disk_mb=512,
                bandwidth_gb=1,
                inode_limit=100,
                dedicated_ips=1,
                max_sites=1,
                max_databases=1,
            )
        )
        db.flush()
        owner = db.get_one(User, 2)
        owner.reseller_id = 3
        owner.email_verified_at = auth.utcnow()
        initial = db.get_one(Plan, 1)
        initial.inode_limit = 100
        initial.dedicated_ips = 1
        reduced = db.get_one(Plan, 2)
        reduced.disk_mb = 256
        reduced.inode_limit = 40
        reduced.bandwidth_gb = 0
        db.add(Account(id=1, plan_id=1, owner_user_id=2, username="tenant"))

    reading = {
        "file_bytes": 0,
        "inodes": 0,
        "filesystem_enforced": False,
        "bandwidth_bytes": 0,
        "bandwidth_month": datetime.now(UTC).strftime("%Y-%m"),
        "bandwidth_blocked": True,
        "bandwidth_pending": True,
        "dedicated_ip": None,
    }
    fake_agent.queue_result(reading)
    fake_agent.queue_result(
        {
            **reading,
            "filesystem_enforced": True,
            "bandwidth_pending": False,
            "file_bytes": 300 * 2**20 + 1,
            "inodes": 70,
        }
    )
    fake_agent.queue_result(
        {
            **reading,
            "filesystem_enforced": True,
            "bandwidth_pending": False,
            "file_bytes": None,
            "inodes": None,
        }
    )
    fake_agent.queue_result(
        {**reading, "filesystem_enforced": True, "bandwidth_pending": False}
    )
    fake_agent.queue_result({"user": "extra"})

    def refresh() -> None:
        with Session(engine) as db:
            database_quota.refresh_hosting(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "",
                1,
            )

    def used() -> dict:
        with Session(engine) as db:
            return resellers.allocated_capacity(db, 3).model_dump()

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            if change == "plan_edit":
                response = await client.patch(
                    "/api/admin/plans/1",
                    json={
                        "revision": 0,
                        "disk_mb": 256,
                        "inode_limit": 40,
                        "bandwidth_gb": 0,
                        "dedicated_ips": 0,
                    },
                )
            else:
                response = await client.patch(f"{ACCOUNTS}/1", json={"plan_id": 2})
            assert response.status_code == 200, response.text
            extra = {**ACCOUNT, "plan_id": 2, "username": "extra"}
            assert used() == {
                "accounts": 1,
                "disk_mb": 512,
                "inode_limit": 100,
                "bandwidth_gb": 1,
                "dedicated_ips": 1,
            }
            rejected = await client.post(ACCOUNTS, json=extra)
            assert rejected.status_code == 409 and "disk allocation" in rejected.text
            await asyncio.to_thread(refresh)
            rejected = await client.post(ACCOUNTS, json=extra)
            assert rejected.status_code == 409 and "disk allocation" in rejected.text
            assert used() == {
                "accounts": 1,
                "disk_mb": 512,
                "inode_limit": 100,
                "bandwidth_gb": 1,
                "dedicated_ips": 0,
            }
            for _ in range(2):
                await asyncio.to_thread(refresh)
                assert used() == {
                    "accounts": 1,
                    "disk_mb": 301,
                    "inode_limit": 70,
                    "bandwidth_gb": 0,
                    "dedicated_ips": 0,
                }
                rejected = await client.post(ACCOUNTS, json=extra)
                assert (
                    rejected.status_code == 409 and "disk allocation" in rejected.text
                )
            await asyncio.to_thread(refresh)
            assert used() == {
                "accounts": 1,
                "disk_mb": 256,
                "inode_limit": 40,
                "bandwidth_gb": 0,
                "dedicated_ips": 0,
            }
            created = await client.post(ACCOUNTS, json=extra)
            assert created.status_code == 201, created.text

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == (
        ["account.sync_quota"] * 4 + ["account.create"]
    )


@pytest.fixture
def reseller_client(engine: Engine) -> None:
    with Session(engine) as db, db.begin():
        db.add(
            User(
                id=3,
                name="Reseller",
                role="reseller",
                email="reseller@example.test",
                password_hash="unused",
            )
        )
        db.flush()
        db.add(
            Reseller(
                user_id=3,
                can_manage_clients=True,
                can_manage_plans=True,
                max_clients=1,
                max_plans=2,
                disk_mb=1000,
                bandwidth_gb=4,
                max_sites=1,
                max_databases=1,
            )
        )
        db.flush()
        owner = db.get_one(User, 2)
        owner.reseller_id = 3
        owner.email_verified_at = auth.utcnow()
        db.add(Account(id=1, plan_id=1, owner_user_id=2, username="tenant"))


@pytest.mark.parametrize("change", ["plan_edit", "plan_swap"])
def test_overallocated_reseller_can_reduce_but_cannot_increase_capacity(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    reseller_client: None,
    change: str,
) -> None:
    with Session(engine) as db, db.begin():
        db.get_one(Plan, 1).disk_mb = 600
        db.get_one(Plan, 2).disk_mb = 400
        db.add(Account(id=2, plan_id=1, owner_user_id=2, username="second"))

    reading = {
        "file_bytes": 0,
        "inodes": 0,
        "filesystem_enforced": True,
        "bandwidth_bytes": 0,
        "bandwidth_month": datetime.now(UTC).strftime("%Y-%m"),
        "bandwidth_blocked": False,
        "bandwidth_pending": False,
        "dedicated_ip": None,
    }
    fake_agent.queue_result({"tenant": {"Ok": reading}, "second": {"Ok": reading}})

    def refresh_batch() -> None:
        with Session(engine) as db:
            database_quota._refresh_hosting_batch(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "",
                [1, 2],
            )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            plan_path = "/api/admin/plans/1"
            response = await client.patch(
                plan_path, json={"revision": 0, "disk_mb": 601}
            )
            assert response.status_code == 409 and "disk allocation" in response.text
            response = await client.patch(
                plan_path, json={"revision": 0, "disk_mb": 400, "dedicated_ips": 1}
            )
            assert (
                response.status_code == 409
                and "dedicated IPs allocation" in response.text
            )
            if change == "plan_edit":
                response = await client.patch(
                    plan_path, json={"revision": 0, "disk_mb": 400}
                )
            else:
                for account_id in (1, 2):
                    response = await client.patch(
                        f"{ACCOUNTS}/{account_id}", json={"plan_id": 2}
                    )
                    assert response.status_code == 200, response.text
            assert response.status_code == 200, response.text
            with Session(engine) as db:
                assert resellers.allocated_capacity(db, 3).disk_mb == 1200
            rejected = await client.post(
                ACCOUNTS, json={**ACCOUNT, "plan_id": 2, "username": "extra"}
            )
            assert rejected.status_code == 409 and "disk allocation" in rejected.text
            await asyncio.to_thread(refresh_batch)

    asyncio.run(exercise())
    (sync,) = fake_agent.calls
    assert sync["op"] == "account.sync_quota_batch"
    assert [
        (policy["user"], policy["disk_mb"]) for policy in sync["params"]["accounts"]
    ] == [
        ("tenant", 400),
        ("second", 400),
    ]
    with Session(engine) as db:
        assert resellers.allocated_capacity(db, 3).disk_mb == 800
        assert db.get_one(Plan, db.get_one(Account, 1).plan_id).disk_mb == 400


def test_reseller_bandwidth_survives_reduction_and_retried_deletion(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    reseller_client: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    month = datetime.now(UTC).strftime("%Y-%m")
    with Session(engine) as db, db.begin():
        db.get_one(Plan, 1).bandwidth_gb = 4
        other_plan = db.get_one(Plan, 2)
        other_plan.disk_mb = 256
        other_plan.bandwidth_gb = 2

    reading = {
        "file_bytes": 0,
        "inodes": 0,
        "filesystem_enforced": True,
        "bandwidth_bytes": 2_200_000_000,
        "bandwidth_month": month,
        "bandwidth_blocked": False,
        "bandwidth_pending": False,
        "dedicated_ip": None,
    }
    fake_agent.queue_result(reading)
    fake_agent.queue_result(
        {**reading, "bandwidth_bytes": 0, "bandwidth_blocked": True}
    )
    fake_agent.queue_error(
        "conflict", "account bandwidth logs are not fully accounted for"
    )
    fake_agent.queue_error(
        "bandwidth_drain_pending", "nginx workers are still draining"
    )
    fake_agent.queue_result(
        {"bandwidth_month": month, "bandwidth_bytes": 3_100_000_000}
    )
    fake_agent.queue_response(
        b""
    )  # The agent may have deleted the account and its logs.
    fake_agent.queue_error("not_found", "managed hosting account not found")

    def refresh() -> None:
        with Session(engine) as db:
            database_quota.refresh_hosting(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "",
                1,
            )

    async def exercise() -> None:
        extra = {**ACCOUNT, "plan_id": 2, "username": "extra"}
        path = f"{ACCOUNTS}/1"
        async with fake_agent.serve(), browser(settings) as client:
            await asyncio.to_thread(refresh)
            lowered = await client.patch(
                "/api/admin/plans/1", json={"revision": 0, "bandwidth_gb": 0}
            )
            assert lowered.status_code == 200, lowered.text
            await asyncio.to_thread(refresh)
            with Session(engine) as db:
                assert resellers.allocated_capacity(db, 3).bandwidth_gb == 3
            rejected = await client.post(ACCOUNTS, json=extra)
            assert (
                rejected.status_code == 409
                and "monthly bandwidth allocation" in rejected.text
            )
            incomplete = await client.delete(path)
            assert incomplete.status_code == 409
            with Session(engine) as db:
                assert not db.get_one(Account, 1).deletion_pending
            assert (await client.delete(path)).status_code == 503
            with Session(engine) as db:
                assert db.get_one(Account, 1).deletion_pending
                assert resellers.allocated_capacity(db, 3).bandwidth_gb == 4
            assert (await client.delete(path)).status_code == 204
            rejected = await client.post(ACCOUNTS, json=extra)
            assert (
                rejected.status_code == 409
                and "monthly bandwidth allocation" in rejected.text
            )

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "account.sync_quota",
        "account.sync_quota",
        "account.finalize_bandwidth",
        "account.finalize_bandwidth",
        "account.finalize_bandwidth",
        "account.delete",
        "account.delete",
    ]
    assert fake_agent.calls[0]["params"]["bandwidth_bytes"] == 4 * 10**9
    assert fake_agent.calls[1]["params"]["bandwidth_bytes"] == 0
    with Session(engine) as db:
        assert db.get(Account, 1) is None
        assert resellers.allocated_capacity(db, 3).bandwidth_gb == 4
        year, month_number = map(int, month.split("-"))
        next_month = datetime(
            year + (month_number == 12), month_number % 12 + 1, 1, tzinfo=UTC
        )
        monkeypatch.setattr(auth, "utcnow", lambda: next_month)
        assert resellers.allocated_capacity(db, 3).bandwidth_gb == 0


@pytest.mark.parametrize("disk_mb", [0, 2**32])
def test_legacy_invalid_disk_still_refreshes_other_hosting_quotas(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, disk_mb: int
) -> None:
    with Session(engine) as db, db.begin():
        plan = db.get_one(Plan, 1)
        plan.disk_mb = disk_mb
        plan.inode_limit = 50
        plan.dedicated_ips = 1
        db.add(
            Account(
                id=1,
                plan_id=1,
                owner_user_id=2,
                username="tenant",
                dedicated_ip="192.0.2.23",
            )
        )
    reading = {
        "file_bytes": 0,
        "inodes": 45,
        "filesystem_enforced": False,
        "bandwidth_bytes": 2000,
        "bandwidth_month": datetime.now(UTC).strftime("%Y-%m"),
        "bandwidth_blocked": False,
        "bandwidth_pending": False,
        "dedicated_ip": "192.0.2.23",
    }
    fake_agent.queue_result(reading)

    def refresh() -> None:
        with Session(engine) as db:
            database_quota.refresh_hosting(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "",
                1,
            )

    async def exercise() -> None:
        async with fake_agent.serve():
            await asyncio.to_thread(refresh)

    asyncio.run(exercise())
    (call,) = fake_agent.calls
    assert call["op"] == "account.sync_quota"
    params = call["params"]
    assert isinstance(params, dict)
    assert params.pop("dispatch_deadline_ns") > 0
    assert params == {
        "user": "tenant",
        "disk_mb": None,
        "inode_limit": 50,
        "bandwidth_bytes": 10**9,
        "dedicated_ip": "192.0.2.23",
    }
    with Session(engine) as db:
        usage = db.get_one(Account, 1).hosting_quota
        assert usage is not None
        assert {field: usage[field] for field in reading} == reading


def test_quota_sync_with_unconfirmed_reply_cannot_be_overtaken(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    with Session(engine) as db, db.begin():
        db.add(Account(id=1, plan_id=1, owner_user_id=2, username="tenant"))

    fake_agent.queue_result({})
    fake_agent.queue_result(
        {
            "file_bytes": 0,
            "inodes": 0,
            "filesystem_enforced": True,
            "bandwidth_bytes": 0,
            "bandwidth_month": datetime.now(UTC).strftime("%Y-%m"),
            "bandwidth_blocked": False,
            "bandwidth_pending": False,
            "dedicated_ip": None,
        }
    )

    def refresh() -> None:
        with Session(engine) as db:
            database_quota.refresh_hosting(
                db,
                AgentClient(settings.agent_socket),
                fake_agent.socket_path.parent / "panel.db",
                "",
                1,
            )

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            with pytest.raises(AgentProtocolError):
                await asyncio.to_thread(refresh)
            with pytest.raises(accounts.AccountConflict, match="still be applying"):
                await asyncio.to_thread(refresh)
            deletion = await client.delete(f"{ACCOUNTS}/1")
            assert deletion.status_code == 409 and "still be applying" in deletion.text
            assert len(fake_agent.calls) == 1
            with Session(engine) as db, db.begin():
                account = db.get_one(Account, 1)
                assert account.hosting_quota_dispatch is not None
                account.hosting_quota_dispatch = {
                    **account.hosting_quota_dispatch,
                    "deadline_ns": 1,
                }
            await asyncio.to_thread(refresh)

    asyncio.run(exercise())
    assert len(fake_agent.calls) == 2
    with Session(engine) as db:
        assert db.get_one(Account, 1).hosting_quota_dispatch is None


def test_quota_migration_preserves_a_larger_provisioned_disk_reservation(
    settings: Settings,
) -> None:
    engine = create_db_engine(settings.db_url, mode="rwc")
    with migration_transaction(engine) as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0046")
        connection.exec_driver_sql(
            "INSERT INTO users (id, role, email, name, password_hash) "
            "VALUES (1, 'client', 'client@example.test', 'Client', 'unused')"
        )
        connection.exec_driver_sql(
            "INSERT INTO plans (id, slug, name, description, price_cents, currency, "
            "period, disk_mb, bandwidth_gb, max_sites, max_databases, features) "
            "VALUES (1, 'starter', 'Starter', '', 0, 'USD', 'monthly', 256, 1, 1, 1, '[]')"
        )
        connection.exec_driver_sql(
            "INSERT INTO accounts (id, owner_user_id, plan_id, username, provisioned_disk_mb) "
            "VALUES (1, 1, 1, 'tenant', 512)"
        )
    migrate(settings.db_url)
    with Session(engine) as db:
        account = db.get_one(Account, 1)
        desired = resellers.AllocatedCapacity.model_validate(db.get_one(Plan, 1))
        assert desired.disk_mb == 256
        assert resellers.effective_capacity(account, desired).disk_mb == 512
