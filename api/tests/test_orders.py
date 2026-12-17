import asyncio
import json
import os
import re
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from threading import Barrier, Event
from time import monotonic, monotonic_ns, sleep

import pytest
from alembic import command
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import BaseModel, ConfigDict, JsonValue
from sqlalchemy import Engine, insert, select, text
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from lpanel import cli
from lpanel.agent import AgentClient, AgentConnectionError
from lpanel.config import Settings
from lpanel.db import (
    db_path,
    migrate,
    migration_config,
    migration_transaction,
    write_transaction,
)
from lpanel.license import service as license_service
from lpanel.main import create_app
from lpanel.models import (
    Account,
    AuditLog,
    EmailToken,
    Job,
    Order,
    OutboxEmail,
    PendingAccountCreate,
    PendingSignup,
    Plan,
    Setting,
    Site,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, jobs, mailer, orders, plans, sites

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
            "secret_key": "test email token secret",
            "smtp_from": "signup@example.test",
            "agent_socket": fake_agent.socket_path,
            "license_dev": "1",
            "license_token_file": tmp_path / "license.token",
        }
    )
    migrate(settings.db_url)
    monkeypatch.setattr(jobs, "POLL_INTERVAL", 0.01)
    monkeypatch.setattr(mailer, "_send", lambda *_: None)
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
        db.add(Setting(key="signups_open", value=True))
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


def test_signup_mail_cap_is_global_and_counts_in_flight_mail(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, landing, _ = panel
    monkeypatch.setattr(mailer, "SIGNUP_QUEUE_LIMIT", 2)
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(OutboxEmail)).one().status = "sending"

    async def concurrent_signups() -> list[int]:
        async def signup(i: int) -> int:
            peer = TestClient(app, base_url=LANDING, client=(f"192.0.2.{i}", 50000))
            response = await asyncio.to_thread(
                peer.post,
                SIGNUP,
                json={**SIGNUP_DATA, "email": f"extra{i}@example.net"},
                headers=signup_headers(peer),
            )
            return response.status_code

        return sorted(await asyncio.gather(signup(2), signup(3)))

    assert asyncio.run(concurrent_signups()) == [202, 429]
    with Session(app.state.db) as db, db.begin():
        mail = db.scalars(select(OutboxEmail).order_by(OutboxEmail.id)).all()
        assert [item.status for item in mail] == ["sending", "queued"]
        assert len(db.scalars(select(PendingSignup)).all()) == 2
        mail[0].status = "sent"
    response = landing.post(
        SIGNUP,
        json={**SIGNUP_DATA, "email": "next@example.net"},
        headers=signup_headers(landing),
    )
    assert response.status_code == 202


def test_signup_guards_and_rate_limit(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA).status_code == 403
    parameters = app.openapi()["paths"][SIGNUP]["post"]["parameters"]
    (csrf_header,) = [item for item in parameters if item["name"] == CSRF_HEADER]
    assert csrf_header["in"] == "header" and csrf_header["required"]
    for content_type in ("text/plain", "application/x-www-form-urlencoded", ""):
        response = landing.post(
            SIGNUP, content=b"{}", headers={**headers, "content-type": content_type}
        )
        assert response.status_code == 415
    assert (
        landing.post(f"{ADMIN}{SIGNUP}", json=SIGNUP_DATA, headers=headers).status_code
        == 403
    )
    closed = admin.put(
        "/api/admin/settings", json={"revision": 0, "signups_open": False}
    )
    assert closed.status_code == 200
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 403
    assert landing.get("/api/public/site").json()["csrf_token"] is None
    reopened = admin.put(
        "/api/admin/settings",
        json={"revision": closed.json()["revision"], "signups_open": True},
    )
    assert reopened.status_code == 200
    sender = app.state.settings.smtp_from
    app.state.settings.smtp_from = " "
    unavailable = landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers)
    assert (
        unavailable.status_code == 503 and "no sender is configured" in unavailable.text
    )
    app.state.settings.smtp_from = "séndér@example.test"
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 503
    app.state.settings.smtp_from = sender
    smtp_host = app.state.settings.smtp_host
    app.state.settings.smtp_host = "invalid relay"
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 503
    app.state.settings.smtp_host = smtp_host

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
        assert db.scalars(select(PendingSignup)).all() == []


def test_open_signup_rejects_a_restricted_license(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    app.state.license.dev = False

    site = landing.get("/api/public/site")
    assert site.status_code == 200
    assert site.json()["signups_open"] is False
    assert site.json()["csrf_token"] is None
    assert "set-cookie" not in site.headers
    assert site.headers["cache-control"] == "no-store"

    restricted = landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers)

    assert restricted.status_code == 402
    assert restricted.json()["code"] == "license_restricted"
    assert restricted.headers["cache-control"] == "no-store"
    with Session(app.state.db) as db:
        assert db.scalars(select(Order)).all() == []
        assert db.scalars(select(OutboxEmail)).all() == []
        assert db.scalars(select(PendingSignup)).all() == []

    app.state.license.dev = True
    assert signup_headers(landing) == headers
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    app.state.license.dev = False
    confirmation = redeem(client, csrf, token)
    assert confirmation.status_code == 402
    assert confirmation.json()["code"] == "license_restricted"
    assert admin.get(ORDERS).json() == []

    app.state.license.dev = True
    assert redeem(client, csrf, token).status_code == 204
    (order,) = admin.get(ORDERS).json()
    app.state.license.dev = False
    approval = admin.post(
        f"{ORDERS}/{order['id']}/approve", json={"revision": order["revision"]}
    )
    assert approval.status_code == 402
    assert approval.json()["code"] == "license_restricted"
    assert admin.get(ORDERS).json() == [order]


def test_signup_accepts_ascii_dns_labels_with_interior_double_hyphens(
    panel: TYPE_PANEL,
) -> None:
    app, landing, _ = panel
    headers = signup_headers(landing)
    for domain in ("xn--a.customer.test", "-ab.customer.test"):
        assert (
            landing.post(
                SIGNUP, json=SIGNUP_DATA | {"primary_domain": domain}, headers=headers
            ).status_code
            == 422
        )
    response = landing.post(
        SIGNUP,
        json=SIGNUP_DATA | {"primary_domain": "AB--CD.customer.test"},
        headers=headers,
    )
    assert response.status_code == 202
    with Session(app.state.db) as db:
        assert (
            db.scalars(select(PendingSignup)).one().primary_domain
            == "ab--cd.customer.test"
        )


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

    assert admin.get(ORDERS).json() == []
    with Session(app.state.db) as db:
        assert db.scalars(select(User).where(User.role == "client")).all() == []
        pending = db.scalars(select(PendingSignup)).one()
        assert (pending.name, pending.email, pending.primary_domain) == (
            "Alice",
            SIGNUP_DATA["email"].lower(),
            DOMAIN,
        )
    original, replacement = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, original).status_code == 400
    assert (
        client.post(SIGNUP_DETAILS, json={"token": original}, headers=csrf).status_code
        == 400
    )
    assert (
        client.post(
            "/api/auth/verify-email", json={"token": replacement}, headers=csrf
        ).status_code
        == 422
    )
    app.state.license.dev = False
    assert redeem(client, csrf, replacement).status_code == 402
    app.state.license.dev = True
    assert redeem(client, csrf, replacement).status_code == 204
    assert redeem(client, csrf, replacement).status_code == 400
    (order,) = admin.get(ORDERS).json()
    path = f"{ORDERS}/{order['id']}"
    decision = {"revision": order["revision"]}
    assert order["status"] == "pending" and order["primary_domain"] == DOMAIN
    assert landing.get(ORDERS, headers=ADMIN_HEADERS).status_code == 403
    assert TestClient(app, base_url=ADMIN).get(ORDERS).status_code == 401
    assert (
        admin.post(
            f"{path}/reject", json=decision, headers={CSRF_HEADER: ""}
        ).status_code
        == 403
    )
    for password, expected in ((SIGNUP_DATA["password"], 401), (OWNER_PASSWORD, 200)):
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": SIGNUP_DATA["email"], "password": password},
                headers=csrf,
            ).status_code
            == expected
        )
    session = client.cookies.get(SESSION_COOKIE)
    client_headers = {
        "Cookie": f"{SESSION_COOKIE}={session}; {CSRF_COOKIE}=csrf",
        CSRF_HEADER: "csrf",
    }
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
        stored = db.scalars(select(Order)).one()
        assert stored.status == "rejected" and stored.admin_note == "Rejected"
        assert stored.decided_at is not None and stored.confirmed_at is not None
        assert db.scalars(
            select(OutboxEmail.template).order_by(OutboxEmail.id)
        ).all() == ["verify_email", "verify_email", "order_rejected"]
        assert db.scalars(select(Job)).all() == []
        assert db.scalars(select(PendingSignup)).all() == []
        actions = db.scalars(select(AuditLog.action)).all()
        assert actions.count("order.signup_requested") == 2
        assert actions.count("order.confirm") == actions.count("order.reject") == 1


def test_mailbox_owner_can_replace_unconfirmed_signup_details(
    panel: TYPE_PANEL,
) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    invalid = SIGNUP_DATA | {"primary_domain": "xn--a.test"}
    assert landing.post(SIGNUP, json=invalid, headers=headers).status_code == 422
    replacement = SIGNUP_DATA | {
        "name": "Mailbox Owner",
        "primary_domain": "Ab--Cd.test",
    }
    assert landing.post(SIGNUP, json=replacement, headers=headers).status_code == 202

    original, current = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, original).status_code == 400
    details = client.post(SIGNUP_DETAILS, json={"token": current}, headers=csrf)
    assert details.json()["primary_domain"] == "ab--cd.test"
    assert admin.get(ORDERS).json() == []
    assert redeem(client, csrf, current).status_code == 204
    (order,) = admin.get(ORDERS).json()
    assert order["primary_domain"] == "ab--cd.test"
    with Session(app.state.db) as db:
        assert db.get_one(User, order["user_id"]).name == "Mailbox Owner"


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


@pytest.mark.parametrize("status", ["rejected", "failed"])
def test_verified_client_can_replace_an_order_from_the_panel(
    panel: TYPE_PANEL,
    status: str,
) -> None:
    app, landing, admin = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, token).status_code == 204
    assert (
        client.post(
            "/api/auth/login",
            json={"identifier": SIGNUP_DATA["email"], "password": OWNER_PASSWORD},
            headers=csrf,
        ).status_code
        == 200
    )
    csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    (initial,) = admin.get(ORDERS).json()
    options_path = "/api/client/upgrade-options"
    order_path = "/api/client/orders/replacement"
    assert (
        client.get(options_path).json()["replacement"]["pending_order_id"]
        == initial["id"]
    )
    order_url = f"{ORDERS}/{initial['id']}"
    if status == "failed":
        occupy_domain(app)
        response = admin.post(
            f"{order_url}/approve", json={"revision": initial["revision"]}
        )
        assert response.status_code == 202, response.text
        assert (
            run_order_job(app, admin, int(response.json()["job_id"]))["status"]
            == "failed"
        )
    else:
        assert (
            admin.post(
                f"{order_url}/reject", json={"revision": initial["revision"]}
            ).status_code
            == 204
        )
    (previous,) = admin.get(ORDERS).json()
    options = client.get(options_path).json()
    assert options["accounts"] == []
    replacement = options["replacement"]
    assert replacement["primary_domain"] == DOMAIN
    (plan,) = replacement["plans"]
    body = {
        "primary_domain": "Replacement.Example.net",
        "rejected_order_id": replacement["rejected_order_id"],
        "plan_slug": plan["slug"],
        "plan_revision": plan["plan_revision"],
    }
    assert client.post(order_path, json=body).status_code == 403
    if status == "failed":
        assert replacement["pending_order_id"] is None
        for domain, reason in [
            ("BÜCHER.test", "Domain or alias is already in use."),
            ("HOSTED.example.org", "Domain or alias is already in use."),
            ("RESERVED.example.org", "Domain or alias is already in use."),
        ]:
            conflict = client.post(
                order_path, json=body | {"primary_domain": domain}, headers=csrf
            )
            assert conflict.status_code == 409 and conflict.json()["detail"] == reason
        assert admin.get(ORDERS).json() == [previous]
    else:
        assert (
            client.post(
                order_path,
                json=body | {"rejected_order_id": initial["id"] + 1},
                headers=csrf,
            ).status_code
            == 409
        )
        conflict = client.post(
            order_path,
            json=body | {"primary_domain": "PANEL.example.test"},
            headers=csrf,
        )
        assert (
            conflict.status_code == 409
            and "reserved for the panel" in conflict.json()["detail"]
        )
        with Session(app.state.db) as db, db.begin():
            db.get_one(Setting, "signups_open").value = False
        assert client.get(options_path).json()["replacement"] is None
        assert client.post(order_path, json=body, headers=csrf).status_code == 403
        with Session(app.state.db) as db, db.begin():
            db.get_one(Setting, "signups_open").value = True
    new_order = client.post(order_path, json=body, headers=csrf)
    assert new_order.status_code == 201, new_order.text
    assert client.post(order_path, json=body, headers=csrf).status_code == 409
    assert (
        client.get(options_path).json()["replacement"]["pending_order_id"]
        == new_order.json()["id"]
    )
    resubmitted, original = admin.get(ORDERS).json()
    assert original["status"] == status
    if status == "failed":
        assert original["retry_mode"] is None
        retry = admin.post(
            f"{order_url}/approve", json={"revision": previous["revision"]}
        )
        assert (
            retry.status_code == 409 and "newer hosting order" in retry.json()["detail"]
        )
    assert resubmitted["status"] == "pending" and resubmitted["confirmed_at"]
    assert resubmitted["primary_domain"] == "replacement.example.net"
    assert resubmitted["upgrade_account_id"] is None
    assert verification_tokens(app) == [token]


OWNER_PASSWORD = "mailbox-owner-password"
SIGNUP_DETAILS = "/api/auth/signup-details"


def confirmation_client(
    app: FastAPI, ip: str = "192.0.2.5"
) -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app, base_url=PANEL, client=(ip, 12345))
    return client, {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}


def redeem(
    client: TestClient, csrf: dict[str, str], token: str, *, signup: bool = True
) -> Response:
    return client.post(
        "/api/auth/verify-email",
        json={"token": token, "password": OWNER_PASSWORD, "signup": signup},
        headers=csrf,
    )


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("slug", "agency"),
        ("name", "Agency"),
        ("price_cents", 100),
        ("currency", "EUR"),
        ("period", "yearly"),
        ("disk_mb", 750),
        ("bandwidth_gb", 8),
        ("inode_limit", 1000),
        ("dedicated_ips", 1),
        ("max_sites", 2),
        ("max_databases", 1),
        ("is_public", False),
        ("id", None),
        ("legacy_snapshot", None),
        ("legacy_snapshot_changed_inode_limit", 1000),
        ("legacy_snapshot_changed_dedicated_ips", 1),
    ],
)
def test_confirmation_requires_saved_plan_terms(
    panel: TYPE_PANEL, field: str, changed: object
) -> None:
    app, landing, admin = panel
    plan = landing.get("/api/public/plans/starter").json()
    revision = plan.pop("signup_revision")
    data = SIGNUP_DATA | {"plan_revision": revision}
    assert (
        landing.post(SIGNUP, json=data, headers=signup_headers(landing)).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    expected = {"primary_domain": DOMAIN, "confirm_only": False} | {
        key: value
        for key, value in plan.items()
        if key not in {"description", "features"}
    }
    details = client.post(SIGNUP_DETAILS, json={"token": token}, headers=csrf)
    assert details.json() == expected and details.headers["cache-control"] == "no-store"
    with Session(app.state.db) as db:
        pending = db.scalars(select(PendingSignup)).one()
        plan_id = db.scalars(select(Plan.id)).one()
        assert pending.plan_snapshot == {
            "id": plan_id,
            **{
                key: value
                for key, value in plan.items()
                if key not in {"description", "features"}
            },
        }
    if field == "id":
        path = f"/api/admin/plans/{plan_id}"
        assert admin.delete(path).status_code == 204
        new_plan = admin.post("/api/admin/plans", json=plan | {"is_public": True})
        assert new_plan.status_code == 201 and new_plan.json()["id"] != plan_id
    elif field.startswith("legacy_snapshot"):
        with Session(app.state.db) as db, db.begin():
            if field != "legacy_snapshot":
                setattr(
                    db.get_one(Plan, plan_id),
                    field.removeprefix("legacy_snapshot_changed_"),
                    changed,
                )
            pending = db.scalars(select(PendingSignup)).one()
            pending.plan_snapshot = {
                name: value
                for name, value in pending.plan_snapshot.items()
                if name not in {"inode_limit", "dedicated_ips"}
            }
    else:
        with Session(app.state.db) as db, db.begin():
            setattr(db.get_one(Plan, plan_id), field, changed)
    assert (
        client.post(SIGNUP_DETAILS, json={"token": token}, headers=csrf).json()
        == expected
    )
    confirmation = redeem(client, csrf, token)
    if field == "legacy_snapshot":
        assert confirmation.status_code == 204, confirmation.text
        (order,) = admin.get(ORDERS).json()
        assert order["plan_snapshot"]["inode_limit"] is None
        assert order["plan_snapshot"]["dedicated_ips"] == 0
        return
    assert confirmation.status_code == 409 and "Sign up again" in confirmation.text
    assert admin.get(ORDERS).json() == []
    with Session(app.state.db) as db:
        assert db.scalars(select(User).where(User.role == "client")).all() == []


@pytest.mark.parametrize(
    ("field", "value"), [("disk_mb", 750), ("inode_limit", 1000), ("dedicated_ips", 1)]
)
def test_signup_rejects_a_plan_edit_after_the_landing_page_loaded(
    panel: TYPE_PANEL, field: str, value: int
) -> None:
    app, landing, _ = panel
    revision = landing.get("/api/public/plans/starter").json()["signup_revision"]
    with Session(app.state.db) as db, db.begin():
        setattr(db.scalars(select(Plan)).one(), field, value)
    response = landing.post(
        SIGNUP,
        json=SIGNUP_DATA | {"plan_revision": revision},
        headers=signup_headers(landing),
    )
    assert response.status_code == 409 and "review it" in response.text
    assert verification_tokens(app) == []


@pytest.mark.parametrize(
    ("field", "value", "legacy"),
    [
        ("inode_limit", 150, False),
        ("dedicated_ips", 0, False),
        ("inode_limit", 150, True),
        ("dedicated_ips", 1, True),
        (None, None, True),
    ],
)
def test_upgrade_approval_compares_normalized_quota_terms(
    panel: TYPE_PANEL, field: str | None, value: int | None, legacy: bool
) -> None:
    app, _, admin = panel
    with Session(app.state.db) as db, db.begin():
        current = db.scalars(select(Plan)).one()
        new_terms = plans.PlanTerms.model_validate(current).model_dump()
        current.inode_limit = 100
        new_terms.update(
            slug="plus",
            name="Plus",
            inode_limit=None if legacy else 200,
            dedicated_ips=0 if legacy else 1,
        )
        db.add(Plan(**new_terms, description="", is_public=True))
        owner = User(
            role="client",
            name="Client",
            email="user@example.net",
            email_verified_at=auth.utcnow(),
            password_hash=auth.password_hasher.hash(OWNER_PASSWORD),
        )
        db.add(owner)
        db.flush()
        db.add(
            Account(
                id=1,
                plan_id=current.id,
                owner_user_id=owner.id,
                username="tenant",
                provisioned_disk_mb=current.disk_mb,
            )
        )
        current_id = current.id

    client, csrf = confirmation_client(app)
    response = client.post(
        "/api/auth/login",
        json={"identifier": "user@example.net", "password": OWNER_PASSWORD},
        headers=csrf,
    )
    assert response.status_code == 200, response.text
    csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    (account,) = client.get("/api/client/upgrade-options").json()["accounts"]
    (plan,) = account["plans"]
    assert (plan["inode_limit"], plan["dedicated_ips"]) == (
        (None, 0) if legacy else (200, 1)
    )
    submitted = client.post(
        "/api/client/orders/upgrade",
        headers=csrf,
        json={
            "account_id": 1,
            "plan_slug": "plus",
            "plan_revision": plan["plan_revision"],
        },
    )
    assert submitted.status_code == 201, submitted.text
    (upgrade,) = admin.get(ORDERS).json()
    if legacy:
        with Session(app.state.db) as db, db.begin():
            order = db.get_one(Order, upgrade["id"])
            order.plan_snapshot = {
                key: term
                for key, term in order.plan_snapshot.items()
                if key not in {"inode_limit", "dedicated_ips"}
            }
        (upgrade,) = admin.get(ORDERS).json()
    if field is not None:
        assert upgrade["plan_snapshot"][field] == plan[field]
        changed = admin.patch(
            f"/api/admin/plans/{upgrade['plan_id']}", json={field: value, "revision": 0}
        )
        assert changed.status_code == 200, changed.text
    approval = admin.post(
        f"{ORDERS}/{upgrade['id']}/approve", json={"revision": upgrade["revision"]}
    )
    if field is None:
        assert approval.status_code == 202, approval.text
        with Session(app.state.db) as db:
            assert db.get_one(Account, 1).plan_id == upgrade["plan_id"]
        return
    assert approval.status_code == 409, approval.text
    assert "review new options" in approval.json()["detail"]
    with Session(app.state.db) as db:
        assert db.get_one(Account, 1).plan_id == current_id
        assert db.get_one(Order, upgrade["id"]).status == "pending"


@pytest.mark.parametrize("bucket", ["ip", "email"])
def test_signup_confirmation_is_rate_limited(panel: TYPE_PANEL, bucket: str) -> None:
    app, landing, _ = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(Plan)).one().is_public = False
    for attempt in range(auth.ATTEMPT_LIMIT + 1):
        offset = 0 if bucket == "ip" else attempt
        client, csrf = confirmation_client(app, f"192.0.2.{10 + offset}")
        response = redeem(client, csrf, "unknown" if bucket == "ip" else token)
        if attempt == auth.ATTEMPT_LIMIT:
            assert response.status_code == 429 and "retry-after" in response.headers
        else:
            assert response.status_code == (400 if bucket == "ip" else 409)


def test_signup_hashes_without_the_write_lock_and_rechecks_replaced_token(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, landing, admin = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    first, first_csrf = confirmation_client(app)
    hashing = Event()
    release = Event()
    passwords: list[str] = []
    hasher = auth.password_hasher

    class RecordingHasher:
        def hash(self, password: str) -> str:
            passwords.append(password)
            hashing.set()
            assert release.wait(20)
            return hasher.hash(password)

    monkeypatch.setattr(auth, "password_hasher", RecordingHasher())

    async def race() -> int:
        confirmation = asyncio.create_task(
            asyncio.to_thread(redeem, first, first_csrf, token)
        )
        try:
            assert await asyncio.to_thread(hashing.wait, 5)
            replacement = await asyncio.wait_for(
                asyncio.to_thread(
                    landing.post,
                    SIGNUP,
                    json={**SIGNUP_DATA, "name": "Replacement"},
                    headers=signup_headers(landing),
                ),
                timeout=10,
            )
            assert replacement.status_code == 202
        finally:
            release.set()
        return (await confirmation).status_code

    assert asyncio.run(race()) == 400
    assert passwords == [OWNER_PASSWORD]
    assert admin.get(ORDERS).json() == []
    _, replacement_token = verification_tokens(app)
    for length in (11, 129):
        rejected = first.post(
            "/api/auth/verify-email",
            headers=first_csrf,
            json={"token": replacement_token, "password": "x" * length, "signup": True},
        )
        assert rejected.status_code == 422
    assert passwords == [OWNER_PASSWORD]
    second, second_csrf = confirmation_client(app, "192.0.2.6")
    assert redeem(second, second_csrf, replacement_token).status_code == 204
    (order,) = admin.get(ORDERS).json()
    assert order["confirmed_at"]


def test_concurrent_signup_confirmations_consume_the_token_once(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, landing, admin = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    first, first_csrf = confirmation_client(app)
    second, second_csrf = confirmation_client(app, "192.0.2.6")
    hashing = Barrier(2)
    hasher = auth.password_hasher

    class ConcurrentHasher:
        def hash(self, password: str) -> str:
            hashing.wait(timeout=5)
            return hasher.hash(password)

    monkeypatch.setattr(auth, "password_hasher", ConcurrentHasher())

    async def redeem_concurrently() -> list[int]:
        responses = await asyncio.gather(
            asyncio.to_thread(redeem, first, first_csrf, token),
            asyncio.to_thread(redeem, second, second_csrf, token),
        )
        return sorted(response.status_code for response in responses)

    assert asyncio.run(redeem_concurrently()) == [204, 400]
    (order,) = admin.get(ORDERS).json()
    assert order["confirmed_at"]
    with Session(app.state.db) as db:
        assert db.scalars(select(PendingSignup)).all() == []


def test_pending_signup_expires_on_a_timer(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, landing, _ = panel
    headers = signup_headers(landing)
    for email in (SIGNUP_DATA["email"], "same-domain@example.net"):
        assert (
            landing.post(
                SIGNUP, json=SIGNUP_DATA | {"email": email}, headers=headers
            ).status_code
            == 202
        )
    expired, active = verification_tokens(app)
    monkeypatch.setattr(orders, "SIGNUP_PURGE_INTERVAL", 0.01)
    client, csrf = confirmation_client(app)
    app.state.settings.smtp_from = ""
    with landing:
        with Session(app.state.db) as db, write_transaction(db):
            stored = db.get_one(PendingSignup, SIGNUP_DATA["email"].lower())
            stored.expires_at = auth.utcnow() - timedelta(seconds=1)
        deadline = monotonic() + 5
        while monotonic() < deadline:
            with Session(app.state.db) as db:
                if db.get(PendingSignup, SIGNUP_DATA["email"].lower()) is None:
                    break
            sleep(0.01)
        else:
            pytest.fail("The signup cleanup timer did not delete the expired row.")
    assert redeem(client, csrf, expired).status_code == 400
    assert redeem(client, csrf, active).status_code == 204


def seed_legacy_order(app: FastAPI, *, verified: bool) -> int:
    with Session(app.state.db) as db, db.begin():
        user = User(
            name="Old Name",
            email=SIGNUP_DATA["email"].lower(),
            role="client",
            password_hash="!",
            email_verified_at=auth.utcnow() if verified else None,
        )
        db.add(user)
        db.flush()
        plan = db.scalars(select(Plan)).one()
        order = Order(
            user_id=user.id,
            plan_id=plan.id,
            plan_snapshot=plans.PlanSnapshot.model_validate(plan).model_dump(),
            primary_domain=DOMAIN,
        )
        db.add(order)
        db.flush()
        return order.id


def test_admin_orders_page_is_bounded_and_uses_the_last_id(panel: TYPE_PANEL) -> None:
    app, _, admin = panel
    first_id = seed_legacy_order(app, verified=True)
    with Session(app.state.db) as db, db.begin():
        order = db.get_one(Order, first_id)
        db.execute(
            insert(Order),
            [
                {
                    "user_id": order.user_id,
                    "plan_id": order.plan_id,
                    "plan_snapshot": order.plan_snapshot,
                    "primary_domain": f"host-{index}.example.test",
                }
                for index in range(51)
            ],
        )

    first = admin.get(ORDERS)
    rows = first.json()
    assert len(rows) == 50
    before_id = first.headers["X-Next-Before-Id"]
    assert before_id == str(rows[-1]["id"])
    body = admin.get(ORDERS, params={"pagination": "body"}).json()
    assert body["items"] == rows
    assert body["next_cursor"] == before_id
    rest = admin.get(ORDERS, params={"before_id": before_id})
    assert [row["id"] for row in rest.json()] == [first_id + 1, first_id]
    assert "X-Next-Before-Id" not in rest.headers


def test_admin_orders_use_a_bounded_cursor(panel: TYPE_PANEL) -> None:
    app, _, admin = panel
    first_id = seed_legacy_order(app, verified=True)
    with Session(app.state.db) as db, db.begin():
        original = db.get_one(Order, first_id)
        for _ in range(2):
            db.add(
                Order(
                    user_id=original.user_id,
                    plan_id=original.plan_id,
                    plan_snapshot=original.plan_snapshot,
                    primary_domain=original.primary_domain,
                )
            )
    first = admin.get(ORDERS, params={"limit": 2})
    first_ids = [row["id"] for row in first.json()]
    assert first_ids == [first_id + 2, first_id + 1]
    assert first.headers["x-next-cursor"] == str(first_ids[-1])
    with Session(app.state.db) as db, db.begin():
        original = db.get_one(Order, first_id)
        db.add(
            Order(
                user_id=original.user_id,
                plan_id=original.plan_id,
                plan_snapshot=original.plan_snapshot,
                primary_domain=original.primary_domain,
            )
        )
    older = admin.get(
        ORDERS, params={"before_id": first.headers["x-next-cursor"], "limit": 2}
    )
    assert [row["id"] for row in older.json()] == [first_id]
    assert "x-next-cursor" not in older.headers
    assert admin.get(ORDERS, params={"limit": 101}).status_code == 422
    assert admin.get(ORDERS, params={"before_id": 0}).status_code == 422


@pytest.mark.parametrize("disk_mb", [0, 2**32])
def test_replacement_order_rejects_out_of_range_disk_quota(
    panel: TYPE_PANEL, disk_mb: int
) -> None:
    app, landing, _ = panel
    order_id = seed_legacy_order(app, verified=True)
    with Session(app.state.db) as db, db.begin():
        order = db.get_one(Order, order_id)
        order.status = "rejected"
        user = db.get_one(User, order.user_id)
        user.password_hash = auth.password_hasher.hash(OWNER_PASSWORD)
        plan = db.scalars(select(Plan)).one()
        plan.disk_mb = disk_mb
    plan = landing.get(f"/api/public/plans/{SIGNUP_DATA['plan_slug']}").json()
    client, csrf = confirmation_client(app)
    login = client.post(
        "/api/auth/login",
        json={"identifier": SIGNUP_DATA["email"], "password": OWNER_PASSWORD},
        headers=csrf,
    )
    assert login.status_code == 200
    options = client.get("/api/client/upgrade-options").json()
    assert options["replacement"]["plans"] == []
    path = "/api/client/orders/replacement"
    data = {
        "rejected_order_id": order_id,
        "plan_slug": plan["slug"],
        "plan_revision": plan["signup_revision"],
        "primary_domain": "replacement.customer.test",
    }
    headers = {CSRF_HEADER: login.json()["csrf_token"]}
    app.state.license.dev = False
    blocked = client.post(path, json=data, headers=headers)
    assert blocked.status_code == 402
    assert blocked.json()["code"] == "license_restricted"
    app.state.license.dev = True
    response = client.post(path, json=data, headers=headers)
    assert response.status_code == 409
    assert "disk quota" in response.json()["detail"]
    with Session(app.state.db) as db:
        assert db.scalars(select(Order.id)).all() == [order_id]


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_order_decision_requires_reviewed_revision(
    panel: TYPE_PANEL, decision: str
) -> None:
    app, landing, admin = panel
    order_id = seed_legacy_order(app, verified=True)
    (before,) = admin.get(ORDERS).json()
    assert before["confirmed_at"] is None
    replacement = SIGNUP_DATA | {"primary_domain": "replacement.example.net"}
    assert (
        landing.post(
            SIGNUP, json=replacement, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert (
        client.post(
            "/api/auth/confirm-order", json={"token": token}, headers=csrf
        ).status_code
        == 204
    )
    path = f"{ORDERS}/{order_id}/{decision}"
    assert admin.post(path, json={}).status_code == 422
    stale = admin.post(path, json={"revision": before["revision"]})
    assert stale.status_code == 409 and "review it again" in stale.text
    (reviewed,) = admin.get(ORDERS).json()
    assert reviewed["status"] == "pending" and reviewed["confirmed_at"]
    assert reviewed["revision"] != before["revision"]
    assert reviewed["primary_domain"] == replacement["primary_domain"]
    with Session(app.state.db) as db:
        assert db.scalars(select(Job)).all() == []
    assert admin.post(path, json={"revision": reviewed["revision"]}).status_code == (
        202 if decision == "approve" else 204
    )


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_cli_lists_and_decides_reviewed_orders(
    panel: TYPE_PANEL,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    decision: str,
) -> None:
    app, _, admin = panel
    settings = app.state.settings
    engine = app.state.db
    order_id = seed_legacy_order(app, verified=True)
    with Session(engine) as db, db.begin():
        db.get(Order, order_id).confirmed_at = auth.utcnow()

    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    original_umask = os.umask(0o022)
    monkeypatch.setattr(
        cli, "_PANEL_CONFIG_DIR", settings.license_token_file.parent / "no-config"
    )
    monkeypatch.setenv("LPANEL_DB_URL", settings.db_url)
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
    monkeypatch.setenv("LPANEL_LICENSE_TOKEN_FILE", str(settings.license_token_file))
    runner = CliRunner()
    try:
        listed = runner.invoke(cli.app, ["order", "list"])
        assert listed.exit_code == 0, listed.output
        (reviewed,) = map(json.loads, listed.stdout.splitlines())
        assert (reviewed["id"], reviewed["primary_domain"], reviewed["status"]) == (
            order_id,
            DOMAIN,
            "pending",
        )
        assert (
            reviewed["confirmed_at"] and reviewed["plan_snapshot"]["slug"] == "starter"
        )
        args = ["order", decision, str(order_id)]
        revision = reviewed["revision"]
        assert runner.invoke(cli.app, args).exit_code == 2
        if decision == "approve":
            denied = runner.invoke(cli.app, [*args, "--revision", str(revision)])
            assert denied.exit_code == 1 and "license_restricted" in denied.stderr
            with Session(engine) as db:
                assert db.get(Order, order_id).status == "pending"
                assert db.scalars(select(Job)).all() == []
            monkeypatch.setenv("LPANEL_LICENSE_DEV", "1")
        stale = runner.invoke(cli.app, [*args, "--revision", str(revision - 1)])
        assert stale.exit_code == 1 and "review it again" in stale.stderr
        decided = runner.invoke(
            cli.app, [*args, "--revision", str(revision), "--admin-note", "Reviewed"]
        )
        assert decided.exit_code == 0, decided.output
    finally:
        os.umask(original_umask)

    with Session(engine) as db:
        order = db.get(Order, order_id)
        assert order.admin_note == "Reviewed"
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == f"order.{decision}")
        ).one()
        assert (entry.target, entry.user_id, entry.ip) == (
            f"order:{order_id}",
            None,
            None,
        )
        job = db.scalars(select(Job)).one_or_none()
        if decision == "reject":
            assert job is None and order.status == "rejected"
            assert db.scalars(select(OutboxEmail.template)).all() == ["order_rejected"]
            return
        assert order.status == "approved" and job is not None

        class PreviousProvisionRequest(BaseModel):
            # The worker before T7.1b required both actor fields.
            model_config = ConfigDict(extra="forbid", strict=True)
            order_id: int
            approver_id: int
            ip: str
            username: str
            account_id: int | None = None

        request = PreviousProvisionRequest.model_validate(job.params)
        actor = db.get_one(User, request.approver_id)
        assert (actor.username, actor.status, actor.email, request.ip) == (
            orders.CLI_ACTOR_USERNAME,
            "disabled",
            None,
            "127.0.0.1",
        )
        actor_id = actor.id
        job_id, username = job.id, request.username
        assert f"job {job_id} queued" in decided.stdout

    fake_agent.queue_result({**SYSTEM_INFO, "php_default": "8.9"})
    fake_agent.queue_result({"user": username})
    fake_agent.queue_result({"docroot": f"/home/{username}/web/{DOMAIN}/public_html"})

    async def provision() -> None:
        completed = asyncio.Event()
        loop = asyncio.get_running_loop()
        finish_job = jobs.finish_job

        def record_completion(
            engine: Engine, finished_id: int, outcome: jobs.JobOutcome
        ) -> None:
            finish_job(engine, finished_id, outcome)
            if finished_id == job_id:
                loop.call_soon_threadsafe(completed.set)

        monkeypatch.setattr(jobs, "finish_job", record_completion)
        async with fake_agent.serve(), app.router.lifespan_context(app):
            await asyncio.wait_for(completed.wait(), timeout=30)

    asyncio.run(provision())
    job_view = admin.get(f"/api/admin/jobs/{job_id}")
    assert job_view.status_code == 200
    assert job_view.json()["status"] == "ok"
    assert [call["op"] for call in fake_agent.calls] == [
        "system.info",
        "account.create",
        "site.create",
    ]
    assert fake_agent.calls[-1]["params"]["php"] == "8.9"
    with Session(engine) as db:
        assert db.get(Order, order_id).status == "provisioned"
        assert (
            db.scalars(
                select(AuditLog.user_id).where(AuditLog.action == "order.provisioned")
            ).one()
            == actor_id
        )


def test_generic_mailbox_verification_cannot_confirm_signup(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    order_id = seed_legacy_order(app, verified=False)
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    client, csrf = confirmation_client(app)
    assert (
        client.post(
            "/api/auth/request-verification",
            json={"email": SIGNUP_DATA["email"]},
            headers=csrf,
        ).status_code
        == 202
    )
    signup, generic = verification_tokens(app)
    assert (
        client.post(
            "/api/auth/confirm-order", json={"token": generic}, headers=csrf
        ).status_code
        == 400
    )
    assert redeem(client, csrf, generic, signup=False).status_code == 204
    assert redeem(client, csrf, signup).status_code == 400
    (pending,) = admin.get(ORDERS).json()
    assert pending["confirmed_at"] is None
    assert (
        admin.post(
            f"{ORDERS}/{order_id}/approve", json={"revision": pending["revision"]}
        ).status_code
        == 409
    )


@pytest.mark.parametrize("state", ["unverified", "verified", "generic_verification"])
def test_migration_discards_unverified_reservations_and_preserves_verified_history(
    panel: TYPE_PANEL, state: str
) -> None:
    app, landing, admin = panel
    verified = state == "verified"
    order_id = seed_legacy_order(app, verified=verified)
    with Session(app.state.db) as db, db.begin():
        order = db.get_one(Order, order_id)
        db.add(
            AuditLog(
                action="order.signup", target=f"order:{order.id}", user_id=order.user_id
            )
        )
        db.add(
            EmailToken(
                user_id=order.user_id,
                kind="verify",
                token_hash=auth.token_hash("old-signup"),
                expires_at=auth.utcnow() + auth.EMAIL_TOKEN_LIFETIME,
                signup_details={"order_id": order_id},
            )
        )
    with migration_transaction(app.state.db) as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0015")
    migrate(app.state.settings.db_url)
    assert (
        admin.put(
            "/api/admin/settings", json={"revision": 0, "signups_open": True}
        ).status_code
        == 200
    )
    with Session(app.state.db) as db:
        old_order = db.get(Order, order_id)
        assert (old_order is not None) == verified
        if old_order is not None:
            assert old_order.confirmed_at is None
        assert db.scalars(select(EmailToken)).all() == []
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, "old-signup").status_code == 400
    if state == "generic_verification":
        assert (
            client.post(
                "/api/auth/request-verification",
                json={"email": SIGNUP_DATA["email"]},
                headers=csrf,
            ).status_code
            == 202
        )
        (generic,) = verification_tokens(app)
        assert redeem(client, csrf, generic, signup=False).status_code == 204
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    token = verification_tokens(app)[-1]
    if state != "unverified":
        assert (
            client.post(
                "/api/auth/confirm-order", json={"token": token}, headers=csrf
            ).status_code
            == 204
        )
    else:
        assert redeem(client, csrf, token).status_code == 204
    (confirmed,) = admin.get(ORDERS).json()
    assert confirmed["confirmed_at"] is not None


def test_plan_deletion_preserves_rejected_order_terms(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    terms = landing.get("/api/public/plans/starter").json()
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, token).status_code == 204
    (pending,) = admin.get(ORDERS).json()
    path = f"/api/admin/plans/{pending['plan_id']}"
    assert (
        admin.patch(
            path,
            json={
                "name": "New name",
                "disk_mb": 250,
                "revision": admin.get(path).json()["revision"],
            },
        ).status_code
        == 200
    )
    assert (
        admin.post(
            f"{ORDERS}/{pending['id']}/reject",
            json={"revision": pending["revision"], "admin_note": "Rejected"},
        ).status_code
        == 204
    )
    (rejected,) = admin.get(ORDERS).json()
    assert admin.delete(path).status_code == 204
    assert landing.get("/api/public/plans/starter").status_code == 404
    (detached,) = admin.get(ORDERS).json()
    assert detached["plan_id"] is None
    assert detached["plan_snapshot"] == rejected["plan_snapshot"]
    assert detached["plan_snapshot"]["id"] == pending["plan_id"]
    assert detached["plan_snapshot"]["name"] == terms["name"]
    assert detached["plan_snapshot"]["disk_mb"] == terms["disk_mb"]
    assert detached["revision"] > rejected["revision"]
    assert detached["status"] == "rejected" and detached["admin_note"] == "Rejected"


@pytest.mark.parametrize("status", ["pending", "rejected"])
def test_migration_preserves_legacy_order_when_plan_is_deleted(
    panel: TYPE_PANEL, status: str
) -> None:
    app, _, admin = panel
    order_id = seed_legacy_order(app, verified=True)
    with migration_transaction(app.state.db) as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0016")
        connection.exec_driver_sql(
            "UPDATE orders SET status = ?, revision = 7 WHERE id = ?",
            (status, order_id),
        )
    migrate(app.state.settings.db_url)
    (order,) = admin.get(ORDERS).json()
    assert order["id"] == order_id and order["status"] == status
    assert order["revision"] == 7 and order["confirmed_at"] is None
    assert order["plan_snapshot"]["slug"] == "starter"
    plan_id = order["plan_id"]
    assert order["plan_snapshot"]["id"] == plan_id
    assert admin.delete(f"/api/admin/plans/{plan_id}").status_code == 204
    assert admin.get(ORDERS).json() == [order | {"plan_id": None, "revision": 8}]
    stale = admin.post(f"{ORDERS}/{order_id}/reject", json={"revision": 7})
    assert stale.status_code == 409 and "review it again" in stale.text

    with migration_transaction(app.state.db) as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="orders reference deleted plans"):
            command.downgrade(config, "0016")


def test_rejected_order_allows_verified_mailbox_to_confirm_a_replacement(
    panel: TYPE_PANEL,
) -> None:
    app, landing, admin = panel
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    (initial_token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, initial_token).status_code == 204
    (first,) = admin.get(ORDERS).json()
    assert (
        admin.post(
            f"{ORDERS}/{first['id']}/reject",
            json={"revision": first["revision"], "admin_note": "Rejected"},
        ).status_code
        == 204
    )
    (rejected,) = admin.get(ORDERS).json()
    with Session(app.state.db) as db:
        user = db.get_one(User, rejected["user_id"])
        original_credentials = (user.password_hash, user.email_verified_at)
    replacement = SIGNUP_DATA | {
        "name": "Other Name",
        "primary_domain": "new.example.net",
    }
    assert landing.post(SIGNUP, json=replacement, headers=headers).status_code == 202
    _, token = verification_tokens(app)
    assert admin.get(ORDERS).json() == [rejected]
    assert redeem(client, csrf, token).status_code == 400
    preview = client.post(SIGNUP_DETAILS, json={"token": token}, headers=csrf)
    assert preview.json()["confirm_only"] is True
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
    assert confirmed["user_id"] == history["user_id"] and confirmed["confirmed_at"]
    assert confirmed["primary_domain"] == replacement["primary_domain"]
    with Session(app.state.db) as db:
        user = db.get_one(User, confirmed["user_id"])
        assert (user.password_hash, user.email_verified_at) == original_credentials
        assert user.name == "Alice"


def approve(panel: TYPE_PANEL) -> tuple[int, int, str]:
    app, landing, admin = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, token).status_code == 204
    with Session(app.state.db) as db:
        order_id = db.scalars(select(Order.id)).one()
    path = f"{ORDERS}/{order_id}/approve"
    decision = {
        "revision": admin.get(ORDERS).json()[0]["revision"],
        "admin_note": "Approved",
    }
    app.state.license.dev = False
    restricted = admin.post(path, json=decision)
    assert restricted.status_code == 402
    assert restricted.json()["code"] == "license_restricted"
    with Session(app.state.db) as db:
        assert db.get_one(Order, order_id).status == "pending"
        assert db.scalars(select(Job)).first() is None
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
        prefix = (
            "ali" if app.state.settings.mysql_provider == "percona" else "alicetest"
        )
        assert isinstance(username, str) and re.fullmatch(
            rf"{prefix}[a-f0-9]{{12}}", username
        )
    return order_id, job_id, username


def wait_for_job(admin: TestClient, job_id: int) -> dict:
    # Give the lifespan worker time to acquire SQLite under shared test load.
    deadline = monotonic() + 20
    while monotonic() < deadline:
        response = admin.get(f"/api/admin/jobs/{job_id}")
        assert response.status_code == 200
        if response.json()["status"] in {"ok", "failed"}:
            return response.json()
        sleep(0.05)
    pytest.fail("Provisioning job did not finish.")


def occupy_domain(app: FastAPI) -> None:
    with Session(app.state.db) as db, db.begin():
        other = User(
            email="other@example.net", name="Other", password_hash="!", role="client"
        )
        plan_id = db.scalars(select(Plan.id)).one()
        db.add(other)
        db.flush()
        account = Account(owner_user_id=other.id, plan_id=plan_id, username="other")
        db.add(account)
        db.flush()
        db.add(
            Site(
                account_id=account.id,
                domain="hosted.example.org",
                aliases=[DOMAIN],
                php_version="8.10",
                pending_operation={
                    "action": "update",
                    "aliases": [DOMAIN, "reserved.example.org"],
                },
            )
        )


def run_order_job(app: FastAPI, admin: TestClient, job_id: int) -> dict:
    async def exercise() -> dict:
        async with app.router.lifespan_context(app):
            return await asyncio.to_thread(wait_for_job, admin, job_id)

    return asyncio.run(exercise())


@pytest.mark.parametrize("action", ["edit", "reject"])
def test_admin_can_resolve_a_failed_preflight(
    panel: TYPE_PANEL, fake_agent: FakeAgent, action: str
) -> None:
    app, _, admin = panel
    order_id, job_id, username = approve(panel)
    occupy_domain(app)
    failed = run_order_job(app, admin, job_id)
    assert failed["status"] == "failed"
    assert failed["error"] == "Domain or alias is already in use."
    assert fake_agent.calls == []
    (order,) = admin.get(ORDERS).json()
    assert order["retry_mode"] == "edit"
    path = f"{ORDERS}/{order_id}"
    decision = {"revision": order["revision"], "admin_note": "Reviewed after failure"}
    if action == "reject":
        app.state.license.dev = False
        assert admin.post(f"{path}/reject", json=decision).status_code == 204
        assert admin.post(f"{path}/approve", json=decision).status_code == 409
        with Session(app.state.db) as db:
            assert db.get_one(Order, order_id).status == "rejected"
            assert db.scalars(select(Job.id)).all() == [job_id]
            assert (
                db.scalars(
                    select(OutboxEmail.template).where(
                        OutboxEmail.template == "order_rejected"
                    )
                ).one()
                == "order_rejected"
            )
            assert (
                db.scalars(select(AuditLog).where(AuditLog.action == "order.reject"))
                .one()
                .target
                == f"order:{order_id}"
            )
        return

    blocked = admin.post(
        f"{path}/approve", json=decision | {"primary_domain": "reserved.example.org"}
    )
    assert blocked.status_code == 409 and blocked.json()["detail"] == failed["error"]
    assert admin.get(ORDERS).json() == [order]
    corrected = "corrected.example.net"
    stale = admin.post(
        f"{path}/approve",
        json=decision
        | {"revision": order["revision"] - 1, "primary_domain": corrected},
    )
    assert stale.status_code == 409 and "This order changed." in stale.json()["detail"]
    assert admin.get(ORDERS).json() == [order]
    response = admin.post(
        f"{path}/approve", json=decision | {"primary_domain": corrected.upper()}
    )
    assert response.status_code == 202, response.text
    retry_id = int(response.json()["job_id"])
    fake_agent.queue_result(SYSTEM_INFO)
    fake_agent.queue_result({"user": username})
    fake_agent.queue_result(
        {"docroot": f"/home/{username}/web/{corrected}/public_html"}
    )

    async def exercise_retry() -> dict:
        async with fake_agent.serve(), app.router.lifespan_context(app):
            return await asyncio.to_thread(wait_for_job, admin, retry_id)

    assert asyncio.run(exercise_retry())["status"] == "ok"
    assert fake_agent.calls[-1]["params"]["domain"] == corrected
    with Session(app.state.db) as db:
        stored = db.get_one(Order, order_id)
        assert (stored.status, stored.primary_domain, stored.admin_note) == (
            "provisioned",
            corrected,
            decision["admin_note"],
        )
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == "order.retry")
        ).one()
        assert entry.details == {"previous_domain": DOMAIN, "primary_domain": corrected}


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
            with Session(app.state.db) as db, write_transaction(db):
                plan = db.scalars(select(Plan)).one()
                if change == "disk":
                    plan.disk_mb = 100
                else:
                    plan.max_sites = 0
        return result

    monkeypatch.setattr(AgentClient, "call", change_plan)

    async def exercise() -> dict:
        job = jobs.claim_next_job(app.state.db, include_kind=orders.PROVISION)
        assert job is not None and job.id == job_id
        settings = app.state.settings
        async with fake_agent.serve():
            outcome = await orders.provision(
                app.state.agent,
                app.state.db,
                db_path(settings.db_url),
                settings,
                app.state.license,
                job,
            )
        jobs.finish_job(app.state.db, job.id, outcome)
        response = admin.get(f"/api/admin/jobs/{job_id}")
        assert response.status_code == 200, response.text
        return response.json()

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


def test_percona_order_account_name_fits_full_database_login(panel: TYPE_PANEL) -> None:
    app, _, _ = panel
    app.state.settings.mysql_provider = "percona"
    _, _, username = approve(panel)
    assert len(f"{username}_{'a' * 16}") <= 32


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
            assert account_row.provisioned_disk_mb == 500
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


@pytest.mark.parametrize("receipt", ["current", "foreign_key", "result"])
def test_upgrade_waits_for_original_order_to_finish_provisioning(
    panel: TYPE_PANEL, fake_agent: FakeAgent, receipt: str
) -> None:
    app, _, admin = panel
    order_id, job_id, username = approve(panel)
    fake_agent.queue_result(SYSTEM_INFO)
    fake_agent.queue_result({"user": username})
    fake_agent.queue_error("config_test_failed", "unavailable")

    async def run_job(id_: int) -> dict:
        async with fake_agent.serve(), app.router.lifespan_context(app):
            return await asyncio.to_thread(wait_for_job, admin, id_)

    failed = asyncio.run(run_job(job_id))
    assert failed["status"] == "failed"
    account_id = failed["result"]["account_id"]
    with Session(app.state.db) as db, db.begin():
        account = db.get_one(Account, account_id)
        starter = db.get_one(Plan, account.plan_id)
        starter_id = starter.id
        values = plans.PlanSnapshot.model_validate(starter).model_dump(exclude={"id"})
        values.update(
            slug="plus", name="Plus", description="", max_sites=2, is_public=True
        )
        db.add(Plan(**values))
        job = db.get_one(Job, job_id)
        if receipt != "current":
            job.params = {
                key: value for key, value in job.params.items() if key != "account_id"
            }
        if receipt == "foreign_key":
            job.result = None
        if receipt == "result":
            job.account_id = None

    client, csrf = confirmation_client(app)
    assert (
        client.post(
            "/api/auth/login",
            json={"identifier": SIGNUP_DATA["email"], "password": OWNER_PASSWORD},
            headers=csrf,
        ).status_code
        == 200
    )
    csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    (options,) = client.get("/api/client/upgrade-options").json()["accounts"]
    (plus,) = options["plans"]
    submitted = client.post(
        "/api/client/orders/upgrade",
        json={
            "account_id": account_id,
            "plan_slug": plus["slug"],
            "plan_revision": plus["plan_revision"],
        },
        headers=csrf,
    )
    assert submitted.status_code == 201, submitted.text
    upgrade, original = admin.get(ORDERS).json()
    assert upgrade["id"] == submitted.json()["id"] and original["id"] == order_id
    path = f"{ORDERS}/{upgrade['id']}/approve"
    decision = {"revision": upgrade["revision"]}

    def assert_upgrade_blocked() -> None:
        blocked = admin.post(path, json=decision)
        assert blocked.status_code == 409, blocked.text
        assert "provisioning" in blocked.json()["detail"]
        with Session(app.state.db) as db:
            assert db.get_one(Account, account_id).plan_id == starter_id
            assert db.get_one(Order, upgrade["id"]).status == "pending"
            assert (
                db.scalars(select(Job).where(Job.kind == "order.upgrade")).first()
                is None
            )

    assert_upgrade_blocked()
    retry = admin.post(
        f"{ORDERS}/{order_id}/approve", json={"revision": original["revision"]}
    )
    assert retry.status_code == 202, retry.text
    assert_upgrade_blocked()

    fake_agent.queue_result(SYSTEM_INFO)
    fake_agent.queue_result({"docroot": f"/home/{username}/web/{DOMAIN}/public_html"})
    resumed = asyncio.run(run_job(int(retry.json()["job_id"])))
    assert resumed["status"] == "ok", resumed
    assert resumed["result"]["account_id"] == account_id
    assert admin.post(path, json=decision).status_code == 202
    with Session(app.state.db) as db:
        assert db.get_one(Order, order_id).status == "provisioned"
        assert db.get_one(Order, upgrade["id"]).status == "provisioned"
        assert db.get_one(Account, account_id).plan_id == upgrade["plan_id"]
    assert [call["op"] for call in fake_agent.calls].count("account.create") == 1


@pytest.mark.parametrize(
    "failure",
    [
        "site",
        "site_reply",
        "account_reply",
        "quota_changed",
        "account_connect",
        "repaired",
        "replaced",
    ],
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
    released_id: int | None = None
    if failure in ("account_reply", "quota_changed"):
        fake_agent.queue_response(b"")
    elif failure == "account_connect":
        call = AgentClient.call

        async def fail_before_dispatch(
            agent: AgentClient,
            op: str,
            params: Mapping[str, JsonValue] | None = None,
            *,
            response_timeout: float | None = None,
        ) -> JsonValue:
            nonlocal released_id
            if op == "account.create" and released_id is None:
                with Session(app.state.db) as db:
                    released_id = db.get_one(PendingAccountCreate, username).account_id
                raise AgentConnectionError("Socket unavailable.", before_dispatch=True)
            return await call(agent, op, params, response_timeout=response_timeout)

        monkeypatch.setattr(AgentClient, "call", fail_before_dispatch)
    else:
        fake_agent.queue_result({"user": username})
        if failure == "site_reply":
            fake_agent.queue_response(b"")
        else:
            fake_agent.queue_error("config_test_failed", "unavailable")

    async def exercise() -> tuple[int | None, dict]:
        async with fake_agent.serve():
            async with app.router.lifespan_context(app):
                failed = await asyncio.to_thread(wait_for_job, admin, job_id)
            assert failed["status"] == "failed"
            with Session(app.state.db) as db, db.begin():
                old_job = db.get_one(Job, job_id)
                account_id = old_job.params["account_id"]
                if failure == "account_connect":
                    assert released_id is not None and account_id is None
                    assert db.get(PendingAccountCreate, username) is None
                    db.scalars(select(Plan)).one().disk_mb = 100
                else:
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
                    pending = db.get_one(PendingAccountCreate, username)
                    assert pending.account_id == account_id and pending.disk_mb == 500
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
            if failure in ("account_reply", "account_connect"):
                fake_agent.queue_result({"user": username})
            if failure not in ("quota_changed", "repaired", "replaced"):
                fake_agent.queue_result(docroot)

            path = f"{ORDERS}/{order_id}/approve"
            (order_view,) = admin.get(ORDERS).json()
            decision = {"revision": order_view["revision"]}
            if failure == "account_connect":
                assert order_view["retry_mode"] == "edit"
            else:
                assert order_view["retry_mode"] == "resume"
                assert (
                    admin.post(
                        path,
                        json=decision | {"primary_domain": "different.example.net"},
                    ).status_code
                    == 409
                )
                assert (
                    admin.post(f"{ORDERS}/{order_id}/reject", json=decision).status_code
                    == 409
                )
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
                pending = db.get_one(PendingAccountCreate, username)
                assert pending.account_id == account_id and pending.disk_mb == 500
        else:
            assert outcome["status"] == "ok" and order.status == "provisioned"
            assert order.provision_error is None
            account = db.scalars(select(Account)).one()
            site = db.scalars(select(Site)).one()
            assert account.id == site.account_id
            if failure == "account_connect":
                (dispatch,) = [
                    item for item in fake_agent.calls if item["op"] == "account.create"
                ]
                assert dispatch["params"]["disk_mb"] == 100
                assert account.id != released_id
            else:
                assert account.id == account_id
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


@pytest.mark.parametrize(
    ("status", "payload", "reserved"),
    [
        ("queued", "{}", False),
        ("running", '{"approver_id": "invalid"}', True),
        ("running", "{invalid json", True),
    ],
)
def test_invalid_provisioning_job_leaves_order_retryable(
    panel: TYPE_PANEL, status: str, payload: str, reserved: bool
) -> None:
    app, _, admin = panel
    order_id, job_id, username = approve(panel)
    with Session(app.state.db) as db, db.begin():
        db.execute(
            text("UPDATE jobs SET params = :params, status = :status WHERE id = :id"),
            {"params": payload, "status": status, "id": job_id},
        )
        if reserved:
            order = db.get_one(Order, order_id)
            db.add(
                PendingAccountCreate(
                    username=username,
                    account_id=42,
                    owner_user_id=order.user_id,
                    plan_id=order.plan_id,
                    disk_mb=500,
                )
            )
        later_id = jobs.enqueue(db, "unsupported.test", {}).id

    with admin:
        failed = wait_for_job(admin, job_id)
        assert failed["status"] == "failed"
        assert failed["error"] == orders.INVALID_PROVISION_REQUEST
        assert wait_for_job(admin, later_id)["error"] == "Unsupported job kind."
    reviewed = admin.get(ORDERS).json()[0]
    assert reviewed["status"] == "failed"
    assert reviewed["provision_error"] == failed["error"]
    assert reviewed["retry_mode"] == ("resume" if reserved else "edit")
    retried = admin.post(
        f"{ORDERS}/{order_id}/approve", json={"revision": reviewed["revision"]}
    )
    assert retried.status_code == 202, retried.text
    with Session(app.state.db) as db:
        retry = db.get_one(Job, int(retried.json()["job_id"]))
        assert retry.params["username"] == username
        assert retry.params["account_id"] == (42 if reserved else None)


def test_order_provisioning_uses_plan_php_default(
    panel: TYPE_PANEL, fake_agent: FakeAgent
) -> None:
    app, _, _ = panel
    _, job_id, username = approve(panel)
    with Session(app.state.db) as db, db.begin():
        plan = db.scalars(select(Plan)).one()
        plan.php_allowed_versions = ["8.6"]
        plan.php_default_version = "8.6"

    async def exercise() -> None:
        job = jobs.claim_next_job(app.state.db, include_kind=orders.PROVISION)
        assert job is not None and job.id == job_id
        settings = app.state.settings
        async with fake_agent.serve():
            fake_agent.queue_result(
                {**SYSTEM_INFO, "php_versions": ["8.5", "8.6"], "php_default": "8.5"}
            )
            fake_agent.queue_result({"user": username})
            fake_agent.queue_result(
                {"docroot": f"/home/{username}/web/{DOMAIN}/public_html"}
            )
            outcome = await orders.provision(
                app.state.agent,
                app.state.db,
                db_path(settings.db_url),
                settings,
                app.state.license,
                job,
            )
        assert outcome.error is None

    asyncio.run(exercise())
    assert fake_agent.calls[-1]["op"] == "site.create"
    assert fake_agent.calls[-1]["params"]["php"] == "8.6"
