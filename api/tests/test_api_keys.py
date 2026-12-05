import asyncio
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from re import sub

import pytest
from alembic import command
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient, Response
from sqlalchemy import insert, select, update
from sqlalchemy.orm import Session
from starlette.types import Receive, Scope, Send

from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate, migration_config, write_transaction
from lpanel.main import create_app
from lpanel.models import Account, ApiKey, AuditLog, EmailToken, Job, Plan, Site, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import admin as admin_service
from lpanel.services import api_keys, audit, auth
from lpanel.services.api_key_scopes import ROUTES

MANAGEMENT = "/api/auth/api-keys"
CSRF = {CSRF_HEADER: "session-csrf"}


@pytest.fixture
def app(tmp_path: Path) -> FastAPI:
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'api-keys.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        agent_socket=tmp_path / "agent.sock",
    )
    migrate(settings.db_url)
    app = create_app(settings)
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            [
                User(
                    id=1,
                    role="admin",
                    username="admin",
                    name="Admin",
                    password_hash="test",
                ),
                User(
                    id=2,
                    role="client",
                    email="first@example.test",
                    name="First",
                    password_hash="test",
                ),
                User(
                    id=3,
                    role="client",
                    email="second@example.test",
                    name="Second",
                    password_hash="test",
                ),
                Plan(
                    id=1,
                    slug="test",
                    name="Test",
                    description="",
                    price_cents=0,
                    currency="USD",
                    period="monthly",
                    disk_mb=200,
                    bandwidth_gb=10,
                    max_sites=2,
                    max_databases=2,
                ),
            ]
        )
        db.flush()
        for user_id in (1, 2, 3):
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=auth.token_hash(f"session-{user_id}"),
                    csrf_token=CSRF[CSRF_HEADER],
                    ip="192.0.2.1",
                    user_agent="test",
                    expires_at=auth.utcnow() + timedelta(hours=1),
                )
            )
        db.add_all(
            [
                Account(id=10, owner_user_id=2, plan_id=1, username="first"),
                Account(id=20, owner_user_id=3, plan_id=1, username="second"),
            ]
        )
    return app


@contextmanager
def browser(
    app: FastAPI,
    user_id: int | None = None,
    *,
    admin: bool = False,
    ip: str = "192.0.2.1",
) -> Iterator[TestClient]:
    host = "admin.example.test" if admin else "panel.example.test"
    cookies = (
        {SESSION_COOKIE: f"session-{user_id}", CSRF_COOKIE: CSRF[CSRF_HEADER]}
        if user_id is not None
        else None
    )
    with closing(
        TestClient(
            app,
            base_url=f"https://{host}",
            client=(ip, 32000),
            cookies=cookies,
            follow_redirects=False,
        )
    ) as client:
        yield client


def key_data(scopes: dict[str, str], **settings: object) -> dict[str, object]:
    return {
        "name": "Integration",
        "scopes": scopes,
        "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        **settings,
    }


def create(browser: TestClient, scopes: dict[str, str], **settings: object) -> Response:
    response = browser.post(MANAGEMENT, json=key_data(scopes, **settings), headers=CSRF)
    assert response.status_code == 201, response.text
    return response


def bearer(key: Response) -> dict[str, str]:
    return {"Authorization": f"Bearer {key.json()['token']}"}


def test_create_use_list_and_revoke_personal_key(app: FastAPI) -> None:
    with browser(app, 2) as owner, browser(app, 3) as other, browser(app) as script:
        payload = key_data({"identity": "read"})
        assert owner.post(MANAGEMENT, json=payload).status_code == 403
        assert script.post(MANAGEMENT, json=payload, headers=CSRF).status_code == 401
        response = create(owner, {"identity": "read"})
        token = response.json()["token"]
        metadata = response.json()["metadata"]
        key_id = metadata["id"]
        assert metadata["last_used_at"] is None
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers.get_list("Set-Cookie") == []
        assert other.get(MANAGEMENT).json()["keys"] == []
        assert other.delete(f"{MANAGEMENT}/{key_id}", headers=CSRF).status_code == 404
        assert owner.delete(f"{MANAGEMENT}/{key_id}").status_code == 403

        used = script.get("/api/client/me", headers=bearer(response))
        assert used.status_code == 200, used.text
        assert used.json()["id"] == 2
        assert used.headers.get_list("Set-Cookie") == []
        inventory = owner.get(MANAGEMENT)
        assert inventory.json()["keys"][0]["last_used_at"] is not None
        assert token not in inventory.text

        with Session(app.state.db) as db:
            stored = db.get_one(ApiKey, key_id)
            assert stored.token_hash == auth.token_hash(token)
            assert stored.token_hash not in inventory.text
        assert owner.delete(f"{MANAGEMENT}/{key_id}", headers=CSRF).status_code == 204
        rejected = owner.get("/api/client/me", headers=bearer(response))
        assert rejected.status_code == 401
        assert rejected.headers["WWW-Authenticate"] == "Bearer"
        assert owner.get(MANAGEMENT).json()["keys"] == []

    with Session(app.state.db) as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.action, row.user_id, row.target) for row in rows] == [
            ("api_key.create", 2, f"api_key:{key_id}"),
            ("api_key.read", 2, f"api_key:{key_id}"),
            ("api_key.revoke", 2, f"api_key:{key_id}"),
        ]
        assert rows[1].details == {"method": "GET", "route": "/api/client/me"}
        assert all(token not in str(row.details) for row in rows)


def test_password_recovery_revokes_the_owners_keys(app: FastAPI) -> None:
    reset_token = "password-reset-token"
    with Session(app.state.db) as db, db.begin():
        db.execute(
            update(User).where(User.id == 2).values(email_verified_at=auth.utcnow())
        )
        db.add(
            EmailToken(
                user_id=2,
                kind="reset",
                token_hash=auth.token_hash(reset_token),
                expires_at=auth.utcnow() + timedelta(hours=1),
            )
        )

    with browser(app, 2) as owner, browser(app, 3) as other, browser(app) as script:
        owner_keys = [bearer(create(owner, {"identity": "read"})) for _ in range(2)]
        other_key = bearer(create(other, {"identity": "read"}))
        for headers in owner_keys:
            assert script.get("/api/client/me", headers=headers).status_code == 200

        reset = owner.post(
            "/api/auth/reset-password",
            json={"token": reset_token, "password": "replacement-password"},
            headers=CSRF,
        )
        assert reset.status_code == 204
        assert owner.get("/api/client/me").status_code == 401
        for headers in owner_keys:
            assert script.get("/api/client/me", headers=headers).status_code == 401
        assert script.get("/api/client/me", headers=other_key).status_code == 200


def test_signed_in_password_change_revokes_only_the_owners_keys(app: FastAPI) -> None:
    current_password = "original-password"
    new_password = "replacement-password"
    with Session(app.state.db) as db, db.begin():
        db.get_one(User, 2).password_hash = auth.password_hasher.hash(current_password)

    path = "/api/client/profile/password"
    identity = "/api/client/me"
    with browser(app, 2) as owner, browser(app, 3) as other, browser(app) as script:
        owner_keys = [bearer(create(owner, {"identity": "read"})) for _ in range(2)]
        other_key = bearer(create(other, {"identity": "read"}))
        rejected = owner.post(
            path,
            json={"current_password": "wrong-password", "new_password": new_password},
            headers=CSRF,
        )
        assert rejected.status_code == 400
        for key in owner_keys:
            assert script.get(identity, headers=key).status_code == 200

        changed = owner.post(
            path,
            json={"current_password": current_password, "new_password": new_password},
            headers=CSRF,
        )
        assert changed.status_code == 204
        assert owner.get(identity).status_code == 200
        assert owner.get(MANAGEMENT).json()["keys"] == []
        for key in owner_keys:
            assert script.get(identity, headers=key).status_code == 401
        assert script.get(identity, headers=other_key).status_code == 200

    with Session(app.state.db) as db:
        assert auth.password_hasher.verify(
            db.get_one(User, 2).password_hash, new_password
        )


def test_key_creation_rechecks_the_issuing_session_after_recovery(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Run recovery after browser authentication but before key creation takes
    # its write lock. Even a new session reusing the deleted ID cannot issue it.
    @contextmanager
    def recover_before_creation(db: Session) -> Iterator[None]:
        with Session(app.state.db) as recovery:
            with recovery.begin():
                session_id = recovery.scalars(
                    select(LoginSession.id).where(LoginSession.user_id == 1)
                ).one()
            admin_service.reset_password(recovery, "admin", "replacement-password")
            with write_transaction(recovery):
                recovery.add(
                    LoginSession(
                        id=session_id,
                        user_id=1,
                        token_hash=auth.token_hash("replacement-session"),
                        csrf_token=CSRF[CSRF_HEADER],
                        ip="192.0.2.1",
                        user_agent="test",
                        expires_at=auth.utcnow() + timedelta(hours=1),
                    )
                )
        with write_transaction(db):
            yield

    with browser(app, 1, admin=True) as owner, browser(app, admin=True) as script:
        issued = bearer(create(owner, {"identity": "read"}))
        monkeypatch.setattr(api_keys, "write_transaction", recover_before_creation)
        rejected = owner.post(
            MANAGEMENT, json=key_data({"identity": "read"}), headers=CSRF
        )
        assert rejected.status_code == 401
        assert "token" not in rejected.json()
        assert script.get("/api/admin/me", headers=issued).status_code == 401
    with Session(app.state.db) as db:
        assert db.scalars(select(ApiKey)).all() == []
        creations = select(AuditLog).where(AuditLog.action == "api_key.create")
        assert len(db.scalars(creations).all()) == 1


def test_redis_password_requires_full_apps_access(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(
            Site(id=1, account_id=10, domain="first.example.test", php_version="8.3")
        )

    redis_status = {
        "socket": "/run/lpanel/test-redis.sock",
        "username": "first",
        "memory_mb": 64,
    }
    redis_connection = {**redis_status, "password": "redis-test-password"}
    path = "/api/client/sites/1/runtime"

    def check() -> None:
        with browser(app, 2) as owner, browser(app) as script:
            read = bearer(create(owner, {"apps": "read"}))
            full = bearer(create(owner, {"apps": "full"}))
            for response, expected in (
                (script.get(path, headers=read), redis_status),
                (owner.get(path, headers=read), redis_status),
                (script.get(path, headers=full), redis_connection),
                (owner.get(path), redis_connection),
            ):
                assert response.status_code == 200, response.text
                assert response.json()["redis"] == expected

    async def exercise() -> None:
        for _ in range(4):
            fake_agent.queue_result([])
            fake_agent.queue_result(redis_connection)
        async with fake_agent.serve():
            await asyncio.to_thread(check)

    asyncio.run(exercise())


def test_read_audit_history_is_bounded_per_actor_without_pruning_mutations(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit, "READ_AUDIT_LIMIT", 3)
    path = "/api/client/me"
    scan = "/api/client/guard/accounts/10/scan"
    with (
        browser(app, 2) as owner,
        browser(app, 3) as other,
        browser(app, 1, admin=True) as admin,
        browser(app) as script,
        browser(app, admin=True) as admin_script,
    ):
        full = bearer(create(owner, {"identity": "read", "guard": "full"}))
        second = bearer(create(owner, {"identity": "read"}))
        other_key = bearer(create(other, {"identity": "read"}))
        admin_key = bearer(create(admin, {"plans": "read"}))
        assert (
            admin_script.get("/api/admin/plans", headers=admin_key).status_code == 200
        )
        assert script.get(path, headers=other_key).status_code == 200
        assert script.get(path, headers=full).status_code == 200
        assert script.post(scan, headers=full).status_code == 202

    def read(index: int) -> int:
        with browser(app, ip=f"192.0.2.{index + 10}") as script:
            return script.get(path, headers=(full, second)[index % 2]).status_code

    with ThreadPoolExecutor(max_workers=4) as executor:
        assert list(executor.map(read, range(8))) == [200] * 8

    with Session(app.state.db) as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        reads = [row for row in rows if row.action == "api_key.read"]
        assert [row.user_id for row in reads] == [1, 3, 2, 2, 2]
        assert [row.details["route"] for row in reads[:2]] == ["/api/admin/plans", path]
        assert all(row.ip != "192.0.2.1" for row in reads[2:])
        writes = [row for row in rows if row.action == "api_key.attempt"]
        assert [row.details for row in writes] == [
            {"method": "POST", "route": "/api/client/guard/accounts/{id}/scan"}
        ]
        assert sum(row.action == "api_key.create" for row in rows) == 4


def test_rejected_write_attempts_are_bounded_and_mutation_audit_survives(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit, "ATTEMPT_AUDIT_LIMIT", 3)
    base = "/api/client/guard/accounts"
    scan = f"{base}/10/scan"
    with browser(app, 2) as owner, browser(app, 3) as other, browser(app) as script:
        primary = create(owner, {"guard": "full"})
        first = bearer(primary)
        second = bearer(create(owner, {"guard": "full"}))
        other_key = bearer(create(other, {"guard": "full"}))
        assert script.post(scan, headers=other_key).status_code == 404
        accepted = script.post(scan, headers=first)
        assert accepted.status_code == 202, accepted.text
        job_id = int(accepted.json()["id"])

    with Session(app.state.db) as db, db.begin():
        db.get_one(Job, job_id).status = "ok"

    rejected = [(f"{base}/invalid/scan", 422), (f"{base}/20/scan", 404), (scan, 429)]

    def write(index: int) -> int:
        with browser(app, ip=f"192.0.2.{index + 10}") as script:
            path, _ = rejected[index % len(rejected)]
            return script.post(path, headers=(first, second)[index % 2]).status_code

    with ThreadPoolExecutor(max_workers=4) as executor:
        assert list(executor.map(write, range(12))) == [422, 404, 429] * 4

    with Session(app.state.db) as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        attempts = [row for row in rows if row.action == "api_key.attempt"]
        assert [row.user_id for row in attempts] == [3, 2, 2, 2]
        assert all(row.ip != "192.0.2.1" for row in attempts[1:])
        mutations = [
            row
            for row in rows
            if row.action not in {"api_key.create", "api_key.attempt"}
        ]
        assert [
            (row.action, row.target, row.user_id, row.details) for row in mutations
        ] == [
            (
                "job.enqueue",
                f"job:{job_id}",
                2,
                {
                    "operation": "guard.scan",
                    "api_key_id": primary.json()["metadata"]["id"],
                },
            ),
        ]


def test_guard_audits_confirmed_bearer_changes_after_agent_rejections(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit, "ATTEMPT_AUDIT_LIMIT", 3)
    path = "/api/client/guard/accounts/10/actions"
    data = {"action": "allow_hash", "id": "a" * 32}

    def check() -> str:
        with browser(app, 2) as owner, browser(app) as script:
            issued = create(owner, {"guard": "full"})
            headers = bearer(issued)
            for _ in range(5):
                assert script.post(path, headers=headers, json=data).status_code == 422
            assert script.post(path, headers=headers, json=data).status_code == 204
            return issued.json()["metadata"]["id"]

    async def exercise() -> str:
        for _ in range(5):
            fake_agent.queue_error("validation", "Invalid finding.")
        fake_agent.queue_result({})
        async with fake_agent.serve():
            return await asyncio.to_thread(check)

    key_id = asyncio.run(exercise())
    with Session(app.state.db) as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [row.action for row in rows] == [
            "api_key.create",
            "api_key.attempt",
            "api_key.attempt",
            "api_key.attempt",
            "guard.allow_hash",
        ]
        assert rows[-1].details == {"account_id": 10, "api_key_id": key_id}


def test_audit_upgrade_prunes_legacy_history_per_actor(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'legacy-audit.db'}"
    engine = create_db_engine(db_url, mode="rwc")
    with engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0062")
        connection.execute(
            insert(User),
            [
                {
                    "id": user_id,
                    "role": role,
                    "username": "admin" if role == "admin" else None,
                    "email": f"user-{user_id}@example.test",
                    "name": role,
                    "password_hash": "test",
                }
                for user_id, role in ((1, "admin"), (2, "client"), (3, "client"))
            ],
        )
        connection.execute(
            insert(AuditLog),
            [
                {
                    "user_id": user_id,
                    "action": "api_key.use",
                    "target": f"api_key:{user_id}",
                    "details": {"method": "GET"},
                }
                for user_id in (1, 3, None)
            ],
        )
        connection.execute(
            insert(AuditLog).values(
                user_id=2,
                action="api_key.use",
                target="api_key:write",
                details={"method": "POST"},
            )
        )
        connection.execute(
            insert(AuditLog),
            [
                {
                    "user_id": 2,
                    "action": "api_key.use",
                    "target": f"api_key:read-{index}",
                    "details": {"method": ("GET", "HEAD", "OPTIONS")[index % 3]},
                }
                for index in range(1002)
            ],
        )
        command.upgrade(config, "0063")
        connection.execute(
            insert(AuditLog),
            [
                {
                    "user_id": 2,
                    "action": "api_key.use",
                    "target": f"api_key:write-{index}",
                    "details": {"method": "POST"},
                }
                for index in range(1002)
            ],
        )
        connection.execute(
            insert(AuditLog).values(user_id=2, action="job.enqueue", target="job:1")
        )

    migrate(db_url)
    with Session(engine) as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.user_id, row.action) for row in rows[:3]] == [
            (1, "api_key.read"),
            (3, "api_key.read"),
            (None, "api_key.read"),
        ]
        reads = [row for row in rows[3:] if row.action == "api_key.read"]
        assert [row.target for row in reads] == [
            f"api_key:read-{index}" for index in range(2, 1002)
        ]
        assert all(row.user_id == 2 for row in reads)
        attempts = [row for row in rows if row.action == "api_key.attempt"]
        assert [row.target for row in attempts] == [
            f"api_key:write-{index}" for index in range(2, 1002)
        ]
        assert all(row.user_id == 2 for row in attempts)
        assert rows[-1].action == "job.enqueue"


def test_scopes_csrf_and_current_owner_rights(app: FastAPI) -> None:
    with (
        browser(app, 2) as owner,
        browser(app) as client_script,
        browser(app, 1, admin=True) as admin,
        browser(app, admin=True) as admin_script,
    ):
        read = bearer(create(owner, {"guard": "read", "files": "read"}))
        full = bearer(create(owner, {"guard": "full", "files": "full"}))
        manage = bearer(
            create(admin, {"guard": "full", "plans": "read", "servers": "full"})
        )

        accounts = client_script.get("/api/client/guard/accounts", headers=read)
        assert [account["id"] for account in accounts.json()["items"]] == ["10"]
        files = client_script.get("/api/client/files/accounts", headers=read)
        assert [account["id"] for account in files.json()] == ["10"]
        assert owner.get("/api/client/me", headers=full).status_code == 403
        scan = "/api/client/guard/accounts/10/scan"
        assert owner.post(scan).status_code == 403
        assert owner.post(scan, headers=read | CSRF).status_code == 403
        assert client_script.post(scan, headers=full).status_code == 202
        foreign = "/api/client/guard/accounts/20"
        assert client_script.get(f"{foreign}/findings", headers=full).status_code == 404
        assert client_script.post(f"{foreign}/scan", headers=full).status_code == 404

        assert (
            admin_script.get("/api/admin/guard/accounts", headers=manage).status_code
            == 200
        )
        assert (
            admin_script.get("/api/admin/guard/accounts", headers=full).status_code
            == 401
        )
        assert (
            client_script.get("/api/admin/guard/accounts", headers=manage).status_code
            == 403
        )
        assert (
            client_script.get("/api/client/guard/accounts", headers=manage).status_code
            == 401
        )
        assert (
            admin_script.get("/api/client/guard/accounts", headers=manage).status_code
            == 403
        )
        assert (
            admin.get(
                "/api/admin/plans", headers={"Host": "panel.example.test", **manage}
            ).status_code
            == 403
        )
        assert owner.get(MANAGEMENT, headers=full).status_code == 403
        assert (
            owner.post(
                MANAGEMENT, headers=full | CSRF, json=key_data({"guard": "full"})
            ).status_code
            == 403
        )
        assert owner.post("/api/auth/logout", headers=full | CSRF).status_code == 403
        assert owner.get("/api/client/profile", headers=full).status_code == 403
        assert admin.get("/api/admin/nodes", headers=manage).status_code == 200
        assert (
            admin.post(
                "/api/admin/nodes/tokens", headers=manage | CSRF, json={}
            ).status_code
            == 403
        )

        with Session(app.state.db) as db, db.begin():
            db.execute(update(User).where(User.id == 2).values(status="disabled"))
        assert (
            client_script.get("/api/client/guard/accounts", headers=full).status_code
            == 401
        )
        with Session(app.state.db) as db, db.begin():
            db.execute(
                update(User)
                .where(User.id == 2)
                .values(status="active", role="admin", username="new-admin")
            )
        assert (
            client_script.get("/api/client/guard/accounts", headers=full).status_code
            == 401
        )
        assert (
            admin_script.get("/api/admin/guard/accounts", headers=full).status_code
            == 401
        )


def test_expiry_ip_allow_list_and_validation(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime.now(UTC)
    with (
        browser(app, 2) as owner,
        browser(app, ip="192.0.2.3") as allowed,
        browser(app, ip="2001:db8::1") as ipv6,
        browser(app, ip="::ffff:192.0.2.8") as mapped,
        browser(app, ip="198.51.100.1") as blocked,
    ):
        role_invalid = key_data({"firewall": "full"})
        assert (
            owner.post(MANAGEMENT, json=role_invalid, headers=CSRF).status_code == 422
        )
        for invalid in (
            key_data({}),
            key_data({"identity": "full"}),
            key_data({"identity": "read"}, expires_at=now.isoformat()),
            key_data(
                {"identity": "read"}, expires_at=now.replace(tzinfo=None).isoformat()
            ),
            key_data({"identity": "read"}, allowed_ips=["192.0.2.9/24"]),
            key_data({"identity": "read"}, allowed_ips=["fe80::1%eth0"]),
        ):
            assert owner.post(MANAGEMENT, json=invalid, headers=CSRF).status_code == 422

        expiry = now + timedelta(hours=1)
        created = create(
            owner,
            {"identity": "read"},
            expires_at=expiry.isoformat(),
            allowed_ips=["192.0.2.0/24", "2001:db8::1", "::ffff:192.0.2.8/128"],
        )
        assert created.json()["metadata"]["allowed_ips"] == [
            "192.0.2.0/24",
            "2001:db8::1/128",
            "192.0.2.8/32",
        ]
        headers = bearer(created)
        assert allowed.get("/api/client/me", headers=headers).status_code == 200
        assert ipv6.get("/api/client/me", headers=headers).status_code == 200
        assert mapped.get("/api/client/me", headers=headers).status_code == 200
        assert (
            blocked.get(
                "/api/client/me",
                headers=headers
                | {"X-Real-IP": "192.0.2.3", "X-Forwarded-For": "192.0.2.3"},
            ).status_code
            == 401
        )
        ambiguous = [*headers.items(), ("Authorization", "Bearer invalid")]
        assert owner.get("/api/client/me", headers=ambiguous).status_code == 401
        assert (
            owner.get(
                "/api/client/me", params={"api_key": created.json()["token"]}
            ).status_code
            == 200
        )
        assert (
            blocked.get(
                "/api/client/me", params={"api_key": created.json()["token"]}
            ).status_code
            == 401
        )
        monkeypatch.setattr(api_keys, "utcnow", lambda: expiry.replace(tzinfo=None))
        assert allowed.get("/api/client/me", headers=headers).status_code == 401


def test_key_and_source_rate_limits(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = datetime.now(UTC).replace(second=0, microsecond=0, tzinfo=None)
    monkeypatch.setattr(api_keys, "utcnow", lambda: clock)
    monkeypatch.setattr(api_keys, "monotonic", lambda: 610.0)
    monkeypatch.setattr(api_keys, "KEY_REQUEST_LIMIT", 2)
    monkeypatch.setattr(api_keys, "SOURCE_REQUEST_LIMIT", 5)
    with browser(app, 2) as owner:
        first = bearer(create(owner, {"identity": "read"}))
        other = bearer(create(owner, {"identity": "read"}))

    def request(headers: dict[str, str], ip: str = "192.0.2.1") -> Response:
        with browser(app, ip=ip) as script:
            return script.get("/api/client/me", headers=headers)

    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(lambda _: request(first).status_code, range(4)))
    assert sorted(statuses) == [200, 200, 429, 429]
    with Session(app.state.db) as db:
        key_uses = db.scalars(select(AuditLog).where(AuditLog.action == "api_key.read"))
        assert len(key_uses.all()) == 2
    persisted = request(first, ip="192.0.2.2")
    assert persisted.status_code == 429
    assert persisted.headers["Retry-After"] == "60"
    assert request(other).status_code == 200
    assert request(other).status_code == 429
    assert request(other, ip="192.0.2.2").status_code == 200

    invalid = {"Authorization": "Bearer invalid"}
    assert all(request(invalid, ip="192.0.2.10").status_code == 401 for _ in range(5))
    limited = request(invalid, ip="192.0.2.10")
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "50"
    clock += timedelta(minutes=1)
    monkeypatch.setattr(api_keys, "monotonic", lambda: 670.0)
    assert request(first).status_code == 200


def test_rate_limits_keep_a_budget_for_new_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(api_keys, "monotonic", lambda: 610.0)
    monkeypatch.setattr(api_keys, "SOURCE_BUCKET_LIMIT", 1)
    monkeypatch.setattr(api_keys, "SOURCE_REQUEST_LIMIT", 2)
    limiter = api_keys.SourceLimiter()
    limiter.charge("192.0.2.1")
    limiter.charge("198.51.100.1")
    limiter.charge("198.51.100.2")
    with pytest.raises(api_keys.RateLimited):
        limiter.charge("198.51.100.3")
    limiter.charge("192.0.2.1")
    with pytest.raises(api_keys.RateLimited):
        limiter.charge("192.0.2.1")


def test_client_bearer_attempts_do_not_charge_admin_sources(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api_keys, "monotonic", lambda: 610.0)
    monkeypatch.setattr(api_keys, "SOURCE_BUCKET_LIMIT", 1)
    monkeypatch.setattr(api_keys, "SOURCE_REQUEST_LIMIT", 2)
    with browser(app, 1, admin=True) as admin:
        admin_key = bearer(create(admin, {"plans": "read"}))

    unknown_key = {"Authorization": "Bearer lpk_" + "x" * 43}
    # The first address uses a dedicated bucket and the second uses overflow.
    for ip in ("192.0.2.1", "192.0.2.2"):
        with browser(app, ip=ip) as client:
            for _ in range(2):
                assert (
                    client.get("/api/client/me", headers=unknown_key).status_code == 401
                )
            limited = client.get("/api/client/me", headers=unknown_key)
            assert limited.status_code == 429
            assert limited.headers["Retry-After"] == "50"
        with browser(app, ip=ip, admin=True) as script:
            assert script.get("/api/admin/plans", headers=admin_key).status_code == 200


def test_busy_key_authentication_can_retry(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api_keys, "AUTH_BUSY_TIMEOUT_MS", 20)
    with browser(app, 2) as owner:
        headers = bearer(create(owner, {"identity": "read"}))
    with browser(app) as script:
        with Session(app.state.db) as writer, write_transaction(writer):
            response = script.get("/api/client/me", headers=headers)
            assert response.status_code == 503
            assert response.headers["Retry-After"] == "1"
        assert script.get("/api/client/me", headers=headers).status_code == 200


def test_ip_allow_list_uses_the_configured_unix_proxy(
    app: FastAPI, tmp_path: Path
) -> None:
    with browser(app, 2) as owner:
        headers = bearer(create(owner, {"identity": "read"}, allowed_ips=["192.0.2.3"]))

    socket = tmp_path / "proxy.sock"
    settings: Settings = app.state.settings
    installed = create_app(settings.model_copy(update={"api_proxy_socket": socket}))

    async def proxy(scope: Scope, receive: Receive, send: Send) -> None:
        await installed(
            {**scope, "server": (str(socket), None), "client": None}, receive, send
        )

    async def exercise() -> None:
        async with AsyncClient(
            transport=ASGITransport(app=proxy),
            base_url="https://panel.example.test",
            headers=headers,
        ) as api:
            assert (
                await api.get("/api/client/me", headers={"X-Real-IP": "192.0.2.3"})
            ).status_code == 200
            spoofed = {"X-Real-IP": "198.51.100.1", "X-Forwarded-For": "192.0.2.3"}
            assert (await api.get("/api/client/me", headers=spoofed)).status_code == 401

    asyncio.run(exercise())


def test_scoped_methods_match_real_routes(app: FastAPI) -> None:
    paths = app.openapi()["paths"]
    for role, routes in ROUTES.items():
        with browser(app, admin=role == "admin") as script:
            for method, path in routes:
                assert method.lower() in paths[path], (method, path)
                example = path.replace("{action}", "restart").replace(
                    "{service}", "mariadb"
                )
                url = sub(r"\{[^{}]+\}", "123", example)
                response = script.request(
                    method, url, headers={"Authorization": "Bearer invalid"}, json={}
                )
                assert response.status_code == 401, (method, path, response.text)
                assert response.headers["WWW-Authenticate"] == "Bearer"


def test_service_keys_cannot_start_or_stop_services(app: FastAPI) -> None:
    with browser(app, 1, admin=True) as owner, browser(app, admin=True) as script:
        headers = bearer(create(owner, {"system": "full"}))
        for action in ("start", "stop", "stop/123"):
            response = script.post(
                f"/api/admin/system/services/nginx/{action}",
                headers=headers,
            )
            assert response.status_code == 403
        assert (
            script.post(
                "/api/admin/system/services/redis/restart", headers=headers
            ).status_code
            == 403
        )


def test_wordpress_keys_keep_only_core_update_permissions(app: FastAPI) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(
            Site(id=1, account_id=10, domain="first.example.test", php_version="8.3")
        )
    with browser(app, 2) as owner, browser(app) as script:
        headers = bearer(create(owner, {"apps": "full"}))
        url = "/api/client/sites/1/wordpress"
        target = {"installation_id": "a" * 32}
        forbidden = script.post(
            url, headers=headers, json={**target, "change": {"action": "prepare"}}
        )
        assert forbidden.status_code == 403
        allowed = script.post(
            url, headers=headers, json={**target, "change": {"action": "update_core"}}
        )
        assert allowed.status_code == 202, allowed.text
