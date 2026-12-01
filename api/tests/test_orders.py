import asyncio
import re
from collections.abc import Mapping
from pathlib import Path
from time import monotonic, monotonic_ns, sleep

import pytest
from alembic import command
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import migrate, migration_config
from lpanel.license import service as license_service
from lpanel.main import create_app
from lpanel.models import (
    Account,
    AuditLog,
    EmailToken,
    Job,
    Order,
    OutboxEmail,
    Plan,
    Site,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, jobs, sites

LANDING = "https://example.test"
PANEL = "https://panel.example.test"
ADMIN = "https://admin.example.test"
ORDERS = "/api/admin/orders"
SIGNUP = "/api/public/signup"
ADMIN_HEADERS = {
    "Cookie": f"{SESSION_COOKIE}=admin; {CSRF_COOKIE}=csrf",
    CSRF_HEADER: "csrf",
}
SIGNUP_DATA = {
    "name": " Alice ",
    "email": "Alice+Test@EXAMPLE.net",
    "password": "example test password",
    "plan_slug": "starter",
    "primary_domain": "BÜCHER.test",
}
DOMAIN = "xn--bcher-kva.test"
TYPE_PANEL = tuple[FastAPI, TestClient, TestClient]
SYSTEM_INFO = {
    "distro": None,
    "kernel": None,
    "uptime_seconds": None,
    "load": None,
    "memory": None,
    "disk": None,
    "php_versions": ["8.9", "8.10"],
    "version": "dev",
    "health": {"status": "ok", "recovery_errors": []},
}


@pytest.fixture
def panel(
    tmp_path: Path, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> TYPE_PANEL:
    settings = Settings.model_validate(
        {
            "db_url": f"sqlite:///{tmp_path / 'panel.db'}",
            "admin_domain": "admin.example.test",
            "panel_domain": "panel.example.test",
            "landing_domain": "example.test",
            "signups_open": True,
            "secret_key": "test email token secret",
            "agent_socket": fake_agent.socket_path,
            "license_dev": "1",
            "license_token_file": tmp_path / "license.token",
        }
    )
    migrate(settings.db_url)
    monkeypatch.setattr(jobs, "POLL_INTERVAL", 0.01)
    monkeypatch.setattr(
        license_service, "STATUS_FILE", tmp_path / "license-status.json"
    )
    monkeypatch.setattr(
        license_service, "REFUSAL_FILE", tmp_path / "license-refusal.json"
    )
    app = create_app(settings)
    with Session(app.state.db) as db, db.begin():
        admin = User(
            username="admin", name="Admin", password_hash="unused", role="admin"
        )
        db.add(admin)
        db.add(
            Plan(
                slug="starter",
                name="Starter",
                description="",
                price_cents=0,
                currency="USD",
                period="monthly",
                disk_mb=500,
                bandwidth_gb=4,
                max_sites=1,
                max_databases=0,
                is_public=True,
            )
        )
        db.flush()
        db.add(
            LoginSession(
                user_id=admin.id,
                token_hash=auth.token_hash("admin"),
                csrf_token="csrf",
                ip="192.0.2.1",
                user_agent="",
                expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
            )
        )
    return (
        app,
        TestClient(app, base_url=LANDING),
        TestClient(app, base_url=ADMIN, headers=ADMIN_HEADERS),
    )


def signup_headers(browser: TestClient) -> dict[str, str]:
    response = browser.get("/api/public/site")
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["signups_open"]
    cookie = response.headers["set-cookie"]
    assert all(
        flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=lax", "Path=/")
    )
    assert "Domain=" not in cookie
    return {CSRF_HEADER: response.json()["csrf_token"]}


def test_signup_guards_and_rate_limit(panel: TYPE_PANEL) -> None:
    app, landing, _ = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA).status_code == 403
    for content_type in ("text/plain", "application/x-www-form-urlencoded", ""):
        response = landing.post(
            SIGNUP, content=b"{}", headers={**headers, "content-type": content_type}
        )
        assert response.status_code == 415
    assert (
        landing.post(f"{ADMIN}{SIGNUP}", json=SIGNUP_DATA, headers=headers).status_code
        == 403
    )
    app.state.license.dev = False
    restricted = landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers)
    assert restricted.status_code == 402
    assert restricted.json()["code"] == "license_restricted"
    app.state.license.dev = True
    app.state.settings.signups_open = False
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 403
    assert landing.get("/api/public/site").json()["csrf_token"] is None
    app.state.settings.signups_open = True

    for attempt in range(auth.ATTEMPT_LIMIT):
        response = landing.post(
            SIGNUP,
            json={
                **SIGNUP_DATA,
                "email": f"bot{attempt}@example.net",
                "honeypot": "bot",
            },
            headers=headers,
        )
        assert response.status_code == 202 and response.content == b""
    response = landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers)
    assert response.status_code == 429
    assert "retry-after" in response.headers
    with Session(app.state.db) as db:
        assert db.scalars(select(Order)).all() == []
        assert db.scalars(select(OutboxEmail)).all() == []


def test_signup_validation_duplicate_and_admin_rejection(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    with Session(app.state.db) as db, db.begin():
        plan = db.scalars(select(Plan)).one()
        plan.is_public = False
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 404
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(Plan)).one().is_public = True
    for invalid in [
        {"primary_domain": "www.example.test"},
        {"primary_domain": "../other.test"},
        {"email": "Alice <al@example.net>"},
        {"name": " "},
    ]:
        response = landing.post(
            SIGNUP, json={**SIGNUP_DATA, **invalid}, headers=headers
        )
        assert response.status_code == 422
        assert SIGNUP_DATA["password"] not in response.text
    for data in [SIGNUP_DATA, {**SIGNUP_DATA, "email": SIGNUP_DATA["email"].lower()}]:
        response = landing.post(SIGNUP, json=data, headers=headers)
        assert response.status_code == 202 and response.content == b""

    (order,) = admin.get(ORDERS).json()
    path = f"{ORDERS}/{order['id']}"
    decision = {"revision": order["revision"]}
    assert order["status"] == "pending" and order["primary_domain"] == DOMAIN
    assert landing.get(ORDERS, headers=ADMIN_HEADERS).status_code == 403
    assert TestClient(app, base_url=ADMIN).get(ORDERS).status_code == 401
    assert admin.post(f"{path}/approve", json=decision).status_code == 409
    assert (
        admin.post(
            f"{path}/reject", json=decision, headers={CSRF_HEADER: ""}
        ).status_code
        == 403
    )
    with Session(app.state.db) as db, db.begin():
        db.add(
            LoginSession(
                user_id=order["user_id"],
                token_hash=auth.token_hash("client"),
                csrf_token="csrf",
                ip="192.0.2.1",
                user_agent="",
                expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
            )
        )
    client_headers = {
        "Cookie": f"{SESSION_COOKIE}=client; {CSRF_COOKIE}=csrf",
        CSRF_HEADER: "csrf",
    }
    assert (
        TestClient(app, base_url=PANEL)
        .get("/api/client/me", headers=client_headers)
        .status_code
        == 200
    )
    assert (
        admin.post(f"{path}/reject", json=decision, headers=client_headers).status_code
        == 401
    )
    # Review remains available during a license restriction.
    app.state.license.dev = False
    assert (
        admin.post(
            f"{path}/reject", json=decision | {"admin_note": "Rejected"}
        ).status_code
        == 204
    )
    assert admin.post(f"{path}/reject", json=decision).status_code == 409
    with Session(app.state.db) as db:
        user = db.get(User, order["user_id"])
        assert user is not None
        assert (user.role, user.name, user.email, user.email_verified_at) == (
            "client",
            "Alice",
            SIGNUP_DATA["email"].lower(),
            None,
        )
        assert user.password_hash == "!"
        stored = db.scalars(select(Order)).one()
        assert stored.status == "rejected" and stored.admin_note == "Rejected"
        assert stored.decided_at is not None
        assert db.scalars(
            select(OutboxEmail.template).order_by(OutboxEmail.id)
        ).all() == ["verify_email", "verify_email", "order_rejected"]
        assert db.scalars(select(Job)).all() == []
        actions = db.scalars(select(AuditLog.action)).all()
        assert actions.count("order.signup") == actions.count("order.reject") == 1


def verification_tokens(app: FastAPI) -> list[str]:
    with Session(app.state.db) as db:
        emails = db.scalars(
            select(OutboxEmail)
            .where(OutboxEmail.template == "verify_email")
            .order_by(OutboxEmail.id)
        )
        return [
            auth.email_token_for_delivery(
                app.state.settings.secret_key.get_secret_value(),
                email.context["token_nonce"],
            )
            for email in emails
        ]


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_order_decision_requires_reviewed_revision(
    panel: TYPE_PANEL, decision: str
) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    (before,) = admin.get(ORDERS).json()
    with Session(app.state.db) as db, db.begin():
        plan = Plan(
            slug="plus",
            name="Plus",
            description="",
            price_cents=0,
            currency="USD",
            period="monthly",
            disk_mb=750,
            bandwidth_gb=4,
            max_sites=2,
            max_databases=0,
            is_public=True,
        )
        db.add(plan)
        db.flush()
        plan_id = plan.id
    replacement = {
        **SIGNUP_DATA,
        "plan_slug": "plus",
        "primary_domain": "replacement.example.net",
    }
    assert landing.post(SIGNUP, json=replacement, headers=headers).status_code == 202
    _, token = verification_tokens(app)
    client = TestClient(app, base_url=PANEL)
    csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    assert (
        client.post(
            "/api/auth/verify-email",
            json={"token": token, "password": "mailbox-owner-password"},
            headers=csrf,
        ).status_code
        == 204
    )

    path = f"{ORDERS}/{before['id']}/{decision}"
    assert admin.post(path, json={}).status_code == 422
    stale = admin.post(path, json={"revision": before["revision"]})
    assert stale.status_code == 409 and "review it again" in stale.text
    (reviewed,) = admin.get(ORDERS).json()
    assert reviewed["status"] == "pending"
    assert reviewed["confirmed_at"] is not None
    assert reviewed["revision"] != before["revision"]
    assert reviewed["primary_domain"] == replacement["primary_domain"]
    assert reviewed["plan_id"] == plan_id != before["plan_id"]
    with Session(app.state.db) as db:
        assert db.scalars(select(Job)).all() == []

    response = admin.post(path, json={"revision": reviewed["revision"]})
    assert response.status_code == (202 if decision == "approve" else 204)


def test_mailbox_verification_alone_cannot_confirm_an_order(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    client = TestClient(app, base_url=PANEL)
    csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    assert (
        client.post(
            "/api/auth/request-verification",
            json={"email": SIGNUP_DATA["email"]},
            headers=csrf,
        ).status_code
        == 202
    )
    _, generic = verification_tokens(app)
    assert (
        client.post(
            "/api/auth/confirm-order", json={"token": generic}, headers=csrf
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/auth/verify-email",
            json={"token": generic, "password": "mailbox-owner-password"},
            headers=csrf,
        ).status_code
        == 204
    )
    (pending,) = admin.get(ORDERS).json()
    path = f"{ORDERS}/{pending['id']}/approve"
    assert pending["confirmed_at"] is None
    assert admin.post(path, json={"revision": pending["revision"]}).status_code == 409
    with Session(app.state.db) as db:
        assert db.get_one(User, pending["user_id"]).email_verified_at is not None
        assert db.scalars(select(Job)).all() == []

    replacement = SIGNUP_DATA | {"primary_domain": "owner.example.net"}
    assert landing.post(SIGNUP, json=replacement, headers=headers).status_code == 202
    token = verification_tokens(app)[-1]
    assert (
        client.post(
            "/api/auth/confirm-order", json={"token": token}, headers=csrf
        ).status_code
        == 204
    )
    (confirmed,) = admin.get(ORDERS).json()
    assert confirmed["id"] == pending["id"] and confirmed["confirmed_at"]
    assert confirmed["primary_domain"] == replacement["primary_domain"]
    assert admin.post(path, json={"revision": confirmed["revision"]}).status_code == 202


def test_migration_preserves_orders_without_assuming_confirmation(
    panel: TYPE_PANEL,
) -> None:
    app, landing, admin = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (order,) = admin.get(ORDERS).json()
    with app.state.db.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0014")
        connection.exec_driver_sql(
            "UPDATE users SET email_verified_at = CURRENT_TIMESTAMP WHERE id = ?",
            (order["user_id"],),
        )
    migrate(app.state.settings.db_url)
    assert admin.get(ORDERS).json() == [order]
    assert (
        admin.post(
            f"{ORDERS}/{order['id']}/approve", json={"revision": order["revision"]}
        ).status_code
        == 409
    )


def test_verification_after_rejection_allows_a_replacement(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    (first,) = admin.get(ORDERS).json()
    assert (
        admin.post(
            f"{ORDERS}/{first['id']}/reject",
            json={"revision": first["revision"], "admin_note": "Rejected"},
        ).status_code
        == 204
    )
    (rejected,) = admin.get(ORDERS).json()
    (initial_token,) = verification_tokens(app)
    client = TestClient(app, base_url=PANEL)
    csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    credentials = {"token": initial_token, "password": "mailbox-owner-password"}
    assert (
        client.post(
            "/api/auth/verify-email", json=credentials, headers=csrf
        ).status_code
        == 204
    )
    assert admin.get(ORDERS).json() == [rejected]
    with Session(app.state.db) as db:
        user = db.get_one(User, rejected["user_id"])
        original_hash = user.password_hash
        original_verification = user.email_verified_at
        assert original_verification is not None

    replacement = SIGNUP_DATA | {
        "name": "Submitted name",
        "primary_domain": "replacement.example.net",
    }
    assert landing.post(SIGNUP, json=replacement, headers=headers).status_code == 202
    _, token = verification_tokens(app)
    pending, history = admin.get(ORDERS).json()
    path = f"{ORDERS}/{pending['id']}/approve"
    assert history == rejected and pending["id"] != history["id"]
    assert admin.post(path, json={"revision": pending["revision"]}).status_code == 409
    assert (
        client.post(
            "/api/auth/verify-email",
            json=credentials | {"token": token, "password": "other-password"},
            headers=csrf,
        ).status_code
        == 400
    )
    assert (
        client.post("/api/auth/confirm-order", json={"token": token}).status_code == 403
    )
    assert (
        client.post(
            "/api/auth/confirm-order", json={"token": token}, headers=csrf
        ).status_code
        == 204
    )
    assert (
        client.post(
            "/api/auth/confirm-order", json={"token": token}, headers=csrf
        ).status_code
        == 400
    )
    confirmed, history = admin.get(ORDERS).json()
    assert history == rejected
    assert confirmed["status"] == "pending" and confirmed["confirmed_at"]
    assert confirmed["user_id"] == history["user_id"]
    assert confirmed["primary_domain"] == replacement["primary_domain"]
    with Session(app.state.db) as db:
        user = db.get_one(User, confirmed["user_id"])
        assert user.password_hash == original_hash
        assert user.email_verified_at == original_verification
        assert user.name == "Alice"
        assert (
            db.scalars(
                select(AuditLog.target).where(AuditLog.action == "order.confirm")
            ).one()
            == f"order:{confirmed['id']}"
        )
    assert admin.post(path, json={"revision": confirmed["revision"]}).status_code == 202


@pytest.mark.parametrize("rejected", [False, True])
def test_mailbox_owner_reclaims_signup(panel: TYPE_PANEL, rejected: bool) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    (before,) = admin.get(ORDERS).json()
    if rejected:
        assert (
            admin.post(
                f"{ORDERS}/{before['id']}/reject", json={"revision": before["revision"]}
            ).status_code
            == 204
        )
    with Session(app.state.db) as db, db.begin():
        user = db.scalars(select(User).where(User.role == "client")).one()
        # Represent an unverified signup and reset token created before the fix.
        user.password_hash = auth.password_hasher.hash(SIGNUP_DATA["password"])
        db.add(
            EmailToken(
                user_id=user.id,
                kind="reset",
                token_hash=auth.token_hash("old-reset"),
                expires_at=auth.utcnow() + auth.EMAIL_TOKEN_LIFETIME,
            )
        )
    signup = {k: v for k, v in SIGNUP_DATA.items() if k != "password"} | {
        "name": "Mailbox Owner",
        "primary_domain": "my-site.example.net",
    }
    assert landing.post(SIGNUP, json=signup, headers=headers).status_code == 202
    # A later unverified request cannot substitute its details into the owner's link.
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    original, owner, later = verification_tokens(app)
    still_unverified = admin.get(ORDERS).json()
    assert still_unverified[-1]["primary_domain"] == DOMAIN
    assert len(still_unverified) == (2 if rejected else 1)

    client = TestClient(app, base_url=PANEL)
    csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    verify = "/api/auth/verify-email"
    reset = "/api/auth/reset-password"
    new_password = "mailbox-owner-password"
    assert client.post(verify, json={"token": owner}, headers=csrf).status_code == 422
    assert (
        client.post(
            reset, json={"token": "old-reset", "password": new_password}, headers=csrf
        ).status_code
        == 400
    )
    assert (
        client.post(
            verify, json={"token": owner, "password": new_password}, headers=csrf
        ).status_code
        == 204
    )
    for token in (original, owner, later):
        assert (
            client.post(
                verify,
                json={"token": token, "password": "other-password"},
                headers=csrf,
            ).status_code
            == 400
        )
    assert (
        client.post(
            reset,
            json={"token": "old-reset", "password": "other-password"},
            headers=csrf,
        ).status_code
        == 400
    )
    for password, expected in ((SIGNUP_DATA["password"], 401), (new_password, 200)):
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": signup["email"], "password": password},
                headers=csrf,
            ).status_code
            == expected
        )
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    assert verification_tokens(app) == [original, owner, later]
    after, *previous = admin.get(ORDERS).json()
    if rejected:
        assert [(order["id"], order["status"]) for order in previous] == [
            (before["id"], "rejected")
        ]
    else:
        assert previous == [] and after["id"] == before["id"]
    assert after["status"] == "pending" and after["user_id"] == before["user_id"]
    assert after["primary_domain"] == signup["primary_domain"]
    with Session(app.state.db) as db:
        assert db.get_one(User, after["user_id"]).name == signup["name"]


def approve(panel: TYPE_PANEL) -> tuple[int, int, str]:
    app, landing, admin = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    with Session(app.state.db) as db:
        order_id = db.scalars(select(Order.id)).one()
    client = TestClient(app, base_url=PANEL)
    csrf = client.get("/api/auth/csrf").json()["csrf_token"]
    assert (
        client.post(
            "/api/auth/verify-email",
            json={"token": token, "password": "mailbox-owner-password"},
            headers={CSRF_HEADER: csrf},
        ).status_code
        == 204
    )
    path = f"{ORDERS}/{order_id}/approve"
    decision = {
        "revision": admin.get(ORDERS).json()[0]["revision"],
        "admin_note": "Approved",
    }
    app.state.license.dev = False
    assert admin.post(path, json=decision).status_code == 402
    app.state.license.dev = True

    async def approve_twice() -> list:
        return await asyncio.gather(
            asyncio.to_thread(admin.post, path, json=decision),
            asyncio.to_thread(admin.post, path, json=decision),
        )

    replies = sorted(asyncio.run(approve_twice()), key=lambda reply: reply.status_code)
    assert [reply.status_code for reply in replies] == [202, 409]
    job_id = int(replies[0].json()["job_id"])
    with Session(app.state.db) as db:
        job = db.scalars(select(Job)).one()
        assert job.id == job_id and job.status == "queued"
        username = job.params["username"]
        assert isinstance(username, str) and re.fullmatch(
            r"alicetest[a-f0-9]{12}", username
        )
    return order_id, job_id, username


def wait_for_job(admin: TestClient, job_id: int) -> dict:
    deadline = monotonic() + 5
    while monotonic() < deadline:
        response = admin.get(f"/api/admin/jobs/{job_id}")
        assert response.status_code == 200
        if response.json()["status"] in {"ok", "failed"}:
            return response.json()
        sleep(0.01)
    pytest.fail("Provisioning job did not finish.")


@pytest.mark.parametrize(
    "change", ["disk", "sites_before_account", "sites_before_site"]
)
def test_provisioning_enforces_plan_limits_after_preflight(
    panel: TYPE_PANEL,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    change: str,
) -> None:
    app, _, admin = panel
    _, job_id, username = approve(panel)
    fake_agent.queue_result(SYSTEM_INFO)
    fake_agent.queue_result({"user": username})
    fake_agent.queue_result({"docroot": f"/home/{username}/web/{DOMAIN}/public_html"})
    call = AgentClient.call

    async def change_plan(
        agent: AgentClient,
        op: str,
        params: Mapping[str, JsonValue] | None = None,
        *,
        response_timeout: float | None = None,
    ) -> JsonValue:
        result = await call(agent, op, params, response_timeout=response_timeout)
        change_after = (
            "account.create" if change == "sites_before_site" else "system.info"
        )
        if op == change_after:
            with Session(app.state.db) as db, db.begin():
                plan = db.scalars(select(Plan)).one()
                if change == "disk":
                    plan.disk_mb = 100
                else:
                    plan.max_sites = 0
        return result

    monkeypatch.setattr(AgentClient, "call", change_plan)

    async def exercise() -> dict:
        async with fake_agent.serve(), app.router.lifespan_context(app):
            return await asyncio.to_thread(wait_for_job, admin, job_id)

    outcome = asyncio.run(exercise())
    operations = [request["op"] for request in fake_agent.calls]
    if change == "disk":
        assert outcome["status"] == "ok"
        assert operations == ["system.info", "account.create", "site.create"]
        assert fake_agent.calls[1]["params"]["disk_mb"] == 100
    else:
        if change == "sites_before_account":
            assert operations == ["system.info"]
        else:
            assert operations == ["system.info", "account.create"]
        assert outcome["status"] == "failed"
        assert "site" in outcome["error"].lower()
        with Session(app.state.db) as db:
            assert db.scalars(select(Site)).all() == []


@pytest.mark.parametrize("failure", [None, "site", "limit"])
def test_approval_worker(
    panel: TYPE_PANEL, fake_agent: FakeAgent, failure: str | None
) -> None:
    app, _, admin = panel
    order_id, job_id, username = approve(panel)
    if failure == "limit":
        with Session(app.state.db) as db, db.begin():
            db.scalars(select(Plan)).one().max_sites = 0
    else:
        fake_agent.queue_result(SYSTEM_INFO)
        fake_agent.queue_result({"user": username})
        if failure == "site":
            fake_agent.queue_error("config_test_failed", "private agent diagnostic")
        else:
            fake_agent.queue_result(
                {"docroot": f"/home/{username}/web/{DOMAIN}/public_html"}
            )

    async def exercise() -> dict:
        async with fake_agent.serve(), app.router.lifespan_context(app):
            return await asyncio.to_thread(wait_for_job, admin, job_id)

    job = asyncio.run(exercise())
    if failure == "limit":
        assert fake_agent.calls == []
    else:
        discovery, account, site = fake_agent.calls
        assert discovery["op"] == "system.info"
        assert account["op"] == "account.create" and account["params"] == {
            "user": username,
            "disk_mb": 500,
        }
        assert site["op"] == "site.create"
        assert site["params"]["php"] == "8.10"
        assert site["params"]["user"] == username and site["params"]["domain"] == DOMAIN

    with Session(app.state.db) as db:
        order = db.get(Order, order_id)
        assert order is not None and order.admin_note == "Approved"
        account_row = db.scalars(select(Account)).one_or_none()
        if failure == "limit":
            assert account_row is None
        else:
            assert account_row is not None
            assert (account_row.owner_user_id, account_row.plan_id) == (
                order.user_id,
                order.plan_id,
            )
        notices = db.scalars(
            select(OutboxEmail.template).order_by(OutboxEmail.id)
        ).all()
        if failure:
            assert job["status"] == order.status == "failed"
            assert job["error"] == order.provision_error
            assert "private agent diagnostic" not in order.provision_error
            assert notices == ["verify_email"]
            assert db.scalars(select(Site)).all() == []
        else:
            assert job["status"] == "ok" and order.status == "provisioned"
            site_row = db.scalars(select(Site)).one()
            assert (
                site_row.pending_operation is None
                and site_row.id == job["result"]["site_id"]
            )
            assert notices == ["verify_email", "order_approved"]
        assert admin.get(ORDERS).json()[0]["provision_error"] == order.provision_error


@pytest.mark.parametrize(
    "failure",
    ["site", "site_reply", "account_reply", "quota_changed", "repaired", "replaced"],
)
def test_retry_provisioning(
    panel: TYPE_PANEL,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    app, landing, admin = panel
    order_id, job_id, username = approve(panel)
    docroot = {"docroot": f"/home/{username}/web/{DOMAIN}/public_html"}
    fake_agent.queue_result(SYSTEM_INFO)
    if failure in ("account_reply", "quota_changed"):
        fake_agent.queue_response(b"")
    else:
        fake_agent.queue_result({"user": username})
        if failure == "site_reply":
            fake_agent.queue_response(b"")
        else:
            fake_agent.queue_error("config_test_failed", "unavailable")

    async def exercise() -> tuple[int, dict]:
        async with fake_agent.serve():
            async with app.router.lifespan_context(app):
                failed = await asyncio.to_thread(wait_for_job, admin, job_id)
            assert failed["status"] == "failed"
            with Session(app.state.db) as db, db.begin():
                old_job = db.get_one(Job, job_id)
                account_id = old_job.params["account_id"]
                assert isinstance(account_id, int)
                if failure == "site":
                    # Older jobs linked the committed account through the job FK only.
                    old_job.params = {
                        key: value
                        for key, value in old_job.params.items()
                        if key != "account_id"
                    }
                if failure == "repaired":
                    db.add(
                        Site(account_id=account_id, domain=DOMAIN, php_version="8.10")
                    )
                if failure == "quota_changed":
                    db.scalars(select(Plan)).one().disk_mb = 100
                if failure == "replaced":
                    original = db.get_one(Account, account_id)
                    plan_id = original.plan_id
                    db.delete(original)
                    db.flush()
                    other = User(
                        email="other@example.net",
                        name="Other",
                        password_hash="!",
                        role="client",
                    )
                    db.add(other)
                    db.flush()
                    db.add(
                        Account(
                            id=account_id + 1,
                            owner_user_id=other.id,
                            plan_id=plan_id,
                            username=username,
                        )
                    )
            if failure == "site_reply":
                # Let the persisted dispatch window expire before redispatching.
                monkeypatch.setattr(
                    sites, "monotonic_ns", lambda: monotonic_ns() + 36_000_000_000
                )
            elif failure != "repaired":
                fake_agent.queue_result(SYSTEM_INFO)
            if failure == "account_reply":
                fake_agent.queue_result({"user": username})
            if failure not in ("quota_changed", "repaired", "replaced"):
                fake_agent.queue_result(docroot)

            path = f"{ORDERS}/{order_id}/approve"
            decision = {"revision": admin.get(ORDERS).json()[0]["revision"]}
            assert (
                landing.post(path, json=decision, headers=ADMIN_HEADERS).status_code
                == 403
            )
            assert (
                admin.post(path, json=decision, headers={CSRF_HEADER: ""}).status_code
                == 403
            )
            app.state.license.dev = False
            assert admin.post(path, json=decision).status_code == 402
            app.state.license.dev = True
            replies = await asyncio.gather(
                asyncio.to_thread(admin.post, path, json=decision),
                asyncio.to_thread(admin.post, path, json=decision),
            )
            assert sorted(response.status_code for response in replies) == [202, 409]
            retry = next(
                response for response in replies if response.status_code == 202
            )
            retry_id = int(retry.json()["job_id"])
            assert retry_id != job_id
            async with app.router.lifespan_context(app):
                outcome = await asyncio.to_thread(wait_for_job, admin, retry_id)
            return account_id, outcome

    account_id, outcome = asyncio.run(exercise())
    operations = [call["op"] for call in fake_agent.calls]
    site_requests = [
        call["params"] for call in fake_agent.calls if call["op"] == "site.create"
    ]
    assert operations.count("account.create") == (
        2 if failure == "account_reply" else 1
    )
    if failure == "site_reply":
        assert len(site_requests) == 2
        assert site_requests[0]["request_id"] == site_requests[1]["request_id"]
        assert site_requests[0]["php"] == site_requests[1]["php"] == "8.10"
        assert operations.count("system.info") == 1
    if failure in ("repaired", "replaced"):
        assert len(site_requests) == 1
    with Session(app.state.db) as db:
        order = db.get_one(Order, order_id)
        assert order.admin_note == "Approved"
        notices = db.scalars(
            select(OutboxEmail.template).order_by(OutboxEmail.id)
        ).all()
        retry_audit = db.scalars(
            select(AuditLog).where(AuditLog.action == "order.retry")
        ).one()
        assert retry_audit.target == f"order:{order_id}"
        if failure in ("quota_changed", "replaced"):
            assert outcome["status"] == order.status == "failed"
            assert db.scalars(select(Site)).all() == []
            assert notices == ["verify_email"]
            if failure == "quota_changed":
                assert "disk quota changed" in outcome["error"]
                assert not site_requests
        else:
            assert outcome["status"] == "ok" and order.status == "provisioned"
            assert order.provision_error is None
            account = db.scalars(select(Account)).one()
            site = db.scalars(select(Site)).one()
            assert account.id == site.account_id == account_id
            assert (
                site.id == outcome["result"]["site_id"]
                and site.pending_operation is None
            )
            assert notices == ["verify_email", "order_approved"]


@pytest.mark.parametrize("finished_site", [True, False])
def test_interrupted_approval(panel: TYPE_PANEL, finished_site: bool) -> None:
    app, _, admin = panel
    order_id, job_id, username = approve(panel)
    with Session(app.state.db) as db, db.begin():
        order = db.get(Order, order_id)
        job = db.get(Job, job_id)
        assert order is not None and job is not None
        account = Account(
            owner_user_id=order.user_id, plan_id=order.plan_id, username=username
        )
        db.add(account)
        db.flush()
        job.account_id = account.id
        job.status = "running"
        db.add(
            Site(
                account_id=account.id,
                domain=DOMAIN,
                php_version="8.3",
                pending_operation=None
                if finished_site
                else {"action": "create", "request_id": "pending"},
            )
        )

    with admin:
        job_view = wait_for_job(admin, job_id)
    expected_job, expected_order = (
        ("ok", "provisioned") if finished_site else ("failed", "failed")
    )
    assert job_view["status"] == expected_job
    assert admin.get(ORDERS).json()[0]["status"] == expected_order
    with Session(app.state.db) as db:
        templates = db.scalars(
            select(OutboxEmail.template).order_by(OutboxEmail.id)
        ).all()
        assert templates == (
            ["verify_email", "order_approved"] if finished_site else ["verify_email"]
        )
