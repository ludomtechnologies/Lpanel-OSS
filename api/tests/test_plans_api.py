import asyncio
import json
from pathlib import Path

import pytest
from alembic import command
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from starlette.types import Message, Scope

from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate, migration_config
from lpanel.main import create_app
from lpanel.middleware import PLAN_BODY_LIMIT
from lpanel.models import Account, AuditLog, Order, PanelSetting, Plan, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth

ADMIN = {"Cookie": f"{SESSION_COOKIE}=admin; {CSRF_COOKIE}=csrf", CSRF_HEADER: "csrf"}
ADMIN_PLANS = "/api/admin/plans"
PUBLIC_PLANS = "/api/public/plans"
PUBLIC_SITE = "/api/public/site"
SIGNUP = "/api/public/signup"
SIGNUP_FIELDS = {
    "name": "New Client",
    "email": "new@example.test",
    "plan_slug": "starter",
    "primary_domain": "new.example.test",
}
PLAN_FIELDS = {
    "slug": "starter",
    "name": "Starter",
    "description": "Shared hosting",
    "price_cents": 1200,
    "currency": "USD",
    "period": "monthly",
    "disk_mb": 1024,
    "bandwidth_gb": 50,
    "max_sites": 2,
    "max_databases": 3,
    "features": ["Managed TLS"],
}


@pytest.fixture
def panel(tmp_path: Path) -> tuple[FastAPI, TestClient]:
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        landing_domain="example.test",
        brand_name="Example Hosting",
        secret_key=SecretStr("test-email-token-key"),
        license_dev="1",
        license_token_file=tmp_path / "license.token",
    )
    migrate(settings.db_url)
    app = create_app(settings)
    with Session(app.state.db) as db, db.begin():
        admin = User(username="admin", password_hash="unused", role="admin", name="A")
        client = User(
            email="client@example.test", password_hash="unused", role="client", name="B"
        )
        db.add_all([admin, client])
        db.flush()
        for user in [admin, client]:
            db.add(
                LoginSession(
                    user_id=user.id,
                    token_hash=auth.token_hash(user.role),
                    csrf_token="csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )
    return app, TestClient(
        app, base_url=f"https://{settings.admin_domain}", client=("192.0.2.1", 50000)
    )


def test_landing_routes_are_in_the_live_openapi_contract(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, _ = panel
    paths = app.openapi()["paths"]
    assert "200" in paths[PUBLIC_SITE]["get"]["responses"]
    assert "200" in paths[PUBLIC_PLANS]["get"]["responses"]
    assert "200" in paths[f"{PUBLIC_PLANS}/{{slug}}"]["get"]["responses"]
    signup = paths[SIGNUP]["post"]
    assert "202" in signup["responses"]
    assert "application/json" in signup["requestBody"]["content"]
    assert any(
        parameter["in"] == "header"
        and parameter["name"] == CSRF_HEADER
        and parameter["required"]
        for parameter in signup["parameters"]
    )


def test_signup_settings_and_csrf_are_scoped_to_the_landing_host(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, admin = panel
    landing = TestClient(app, base_url="https://example.test")
    closed = landing.get(PUBLIC_SITE)
    assert closed.headers["Cache-Control"] == "no-store"
    assert "set-cookie" not in closed.headers
    assert closed.json()["signups_open"] is False
    assert landing.post(SIGNUP, json=SIGNUP_FIELDS).status_code == 403

    with Session(app.state.db) as db, db.begin():
        db.add_all(
            [
                PanelSetting(key="signups_open", value=True),
                PanelSetting(key="logo_url", value="/logo.png"),
            ]
        )

    opened = landing.get(PUBLIC_SITE)
    assert opened.headers["Cache-Control"] == "no-store"
    token = opened.json()["csrf_token"]
    assert opened.json()["signups_open"] is True
    assert opened.json()["logo_url"] == "/logo.png"
    cookie = opened.headers["set-cookie"]
    assert cookie.startswith(f"{CSRF_COOKIE}={token};")
    assert all(
        flag in cookie.lower()
        for flag in ("secure", "httponly", "path=/", "samesite=lax")
    )
    assert "domain=" not in cookie.lower()
    assert landing.get(PUBLIC_SITE).json()["csrf_token"] == token
    admin_site = admin.get(PUBLIC_SITE)
    assert admin_site.json()["csrf_token"] is None
    assert "set-cookie" not in admin_site.headers
    assert admin.post(SIGNUP, json=SIGNUP_FIELDS, headers=ADMIN).status_code == 403
    assert landing.post(SIGNUP, json=SIGNUP_FIELDS).status_code == 403
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_FIELDS, headers={CSRF_HEADER: "mismatch"}
        ).status_code
        == 403
    )
    assert (
        landing.post(
            SIGNUP, data=SIGNUP_FIELDS, headers={CSRF_HEADER: token}
        ).status_code
        == 415
    )

    app.state.license.dev = False
    response = landing.post(SIGNUP, json=SIGNUP_FIELDS, headers={CSRF_HEADER: token})
    assert response.status_code == 402
    assert response.headers["Cache-Control"] == "no-store"
    with Session(app.state.db) as db, db.begin():
        setting = db.get(PanelSetting, "signups_open")
        assert setting is not None
        setting.value = False
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_FIELDS, headers={CSRF_HEADER: token}
        ).status_code
        == 403
    )

    with Session(app.state.db) as db:
        assert db.scalar(select(Order)) is None


def test_signup_rate_limits_and_refuses_hidden_plans_and_reserved_domains(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, admin = panel
    assert admin.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS).status_code == 201
    with Session(app.state.db) as db, db.begin():
        db.add(PanelSetting(key="signups_open", value=True))

    landing = TestClient(
        app, base_url="https://example.test", client=("192.0.2.2", 50000)
    )
    headers = {CSRF_HEADER: landing.get(PUBLIC_SITE).json()["csrf_token"]}
    assert landing.post(SIGNUP, json=SIGNUP_FIELDS, headers=headers).status_code == 404
    reserved = {**SIGNUP_FIELDS, "primary_domain": "www.example.test"}
    assert landing.post(SIGNUP, json=reserved, headers=headers).status_code == 422
    trap = {**SIGNUP_FIELDS, "honeypot": "filled"}
    for _ in range(auth.ATTEMPT_LIMIT - 2):
        assert landing.post(SIGNUP, json=trap, headers=headers).status_code == 202
    response = landing.post(SIGNUP, json=SIGNUP_FIELDS, headers=headers)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == str(int(auth.RATE_WINDOW.total_seconds()))
    with Session(app.state.db) as db:
        assert db.scalar(select(Order)) is None


def test_restricted_license_blocks_plan_creation(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    app.state.license.dev = False

    response = browser.post(ADMIN_PLANS, json=PLAN_FIELDS, headers=ADMIN)

    assert response.status_code == 402
    assert response.json()["code"] == "license_restricted"
    with Session(app.state.db) as db:
        assert db.scalars(select(Plan)).first() is None


@pytest.mark.parametrize(
    ("method", "path"), [("POST", ADMIN_PLANS), ("PATCH", f"{ADMIN_PLANS}/1")]
)
@pytest.mark.parametrize("content_length", [None, PLAN_BODY_LIMIT + 1, 1])
def test_plan_body_limit_rejects_unauthenticated_requests_before_parsing(
    panel: tuple[FastAPI, TestClient],
    method: str,
    path: str,
    content_length: int | None,
) -> None:
    app, _ = panel
    headers = [
        (b"host", b"admin.example.test"),
        (b"content-type", b"application/json"),
    ]
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    scope: Scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers,
    }
    chunks = iter((b"x" * PLAN_BODY_LIMIT, b"x", b""))
    reads = 0
    messages: list[Message] = []

    async def receive() -> Message:
        nonlocal reads
        reads += 1
        chunk = next(chunks)
        return {"type": "http.request", "body": chunk, "more_body": bool(chunk)}

    async def send(message: Message) -> None:
        messages.append(message)

    asyncio.run(app(scope, receive, send))
    assert messages[0]["status"] == 413
    assert reads == (0 if content_length == PLAN_BODY_LIMIT + 1 else 2)


def test_plan_writes_accept_exact_body_limit(panel: tuple[FastAPI, TestClient]) -> None:
    _, browser = panel
    headers = {**ADMIN, "Content-Type": "application/json"}
    created = browser.post(
        ADMIN_PLANS,
        headers=headers,
        content=json.dumps(PLAN_FIELDS).encode().ljust(PLAN_BODY_LIMIT),
    )
    assert created.status_code == 201
    path = f"{ADMIN_PLANS}/{created.json()['id']}"
    updated = browser.patch(
        path,
        headers=headers,
        content=b'{"name":"Updated"}'.ljust(PLAN_BODY_LIMIT),
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Updated"


def test_admin_plan_crud_and_audit(panel: tuple[FastAPI, TestClient]) -> None:
    app, browser = panel
    with TestClient(app, base_url="https://example.test") as landing:
        created = browser.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS)
        assert created.status_code == 201
        plan = created.json()
        assert plan == {
            **PLAN_FIELDS,
            "id": plan["id"],
            "created_at": plan["created_at"],
            "is_public": False,
            "sort_order": 0,
        }
        path = f"{ADMIN_PLANS}/{plan['id']}"
        assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == [plan]
        assert browser.get(path, headers=ADMIN).json() == plan
        assert landing.get(f"{PUBLIC_PLANS}/starter").status_code == 404

        changes = {"name": "Starter Plus", "is_public": True, "sort_order": -1}
        response = browser.patch(path, headers=ADMIN, json=changes)
        assert response.status_code == 200
        assert response.json() == {**plan, **changes}
        assert landing.get(f"{PUBLIC_PLANS}/starter").json() == {
            **PLAN_FIELDS,
            "name": changes["name"],
        }
        assert (
            browser.patch(path, headers=ADMIN, json={"is_public": False}).status_code
            == 200
        )
        assert landing.get(f"{PUBLIC_PLANS}/starter").status_code == 404

        deleted = browser.delete(path, headers=ADMIN)
        assert deleted.status_code == 204
        assert deleted.content == b""
        assert browser.get(path, headers=ADMIN).status_code == 404
        assert browser.patch(path, headers=ADMIN, json=changes).status_code == 404
        assert browser.delete(path, headers=ADMIN).status_code == 404

    with Session(app.state.db) as db:
        admin_id = db.scalar(select(User.id).where(User.role == "admin"))
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.action, row.target, row.user_id, row.ip) for row in rows] == [
            (f"plan.{action}", f"plan:{plan['id']}", admin_id, "192.0.2.1")
            for action in ["create", "update", "update", "delete"]
        ]


def test_public_catalog_orders_and_projects_existing_plans(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, _ = panel
    with Session(app.state.db) as db, db.begin():
        for slug, sort_order, is_public in [
            ("basic", 20, True),
            ("hidden", 0, False),
            ("pro", 10, True),
            ("plus", 20, True),
        ]:
            db.add(
                Plan(
                    **{**PLAN_FIELDS, "slug": slug},
                    sort_order=sort_order,
                    is_public=is_public,
                )
            )

    landing = TestClient(app, base_url="https://example.test")
    expected = [{**PLAN_FIELDS, "slug": slug} for slug in ["pro", "basic", "plus"]]
    response = landing.get(PUBLIC_PLANS)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json() == expected
    assert landing.get(f"{PUBLIC_PLANS}/pro").json() == expected[0]
    hidden = landing.get(f"{PUBLIC_PLANS}/hidden")
    missing = landing.get(f"{PUBLIC_PLANS}/unknown")
    assert hidden.status_code == missing.status_code == 404
    assert hidden.json() == missing.json()
    assert hidden.headers["Cache-Control"] == "no-store"
    assert landing.post(PUBLIC_PLANS, json=PLAN_FIELDS).status_code == 405
    assert landing.get("/api/public/site").json() == {
        "brand_name": "Example Hosting",
        "logo_url": None,
        "panel_url": "https://panel.example.test/",
        "signups_open": False,
        "csrf_token": None,
    }


def test_admin_routes_require_host_role_and_csrf(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    assert (
        browser.get(
            "/api/client/me",
            headers={
                "Host": "panel.example.test",
                "Cookie": f"{SESSION_COOKIE}=client",
            },
        ).status_code
        == 200
    )
    for method, path, body in [
        ("GET", ADMIN_PLANS, None),
        ("GET", f"{ADMIN_PLANS}/1", None),
        ("POST", ADMIN_PLANS, PLAN_FIELDS),
        ("PATCH", f"{ADMIN_PLANS}/1", {"price_cents": 0}),
        ("DELETE", f"{ADMIN_PLANS}/1", None),
    ]:
        assert browser.request(method, path, json=body).status_code == 401
        assert (
            browser.request(
                method, path, headers={**ADMIN, "Host": "example.test"}, json=body
            ).status_code
            == 403
        )
        assert (
            browser.request(
                method, path, headers={"Cookie": f"{SESSION_COOKIE}=client"}, json=body
            ).status_code
            == 401
        )
        if method != "GET":
            assert (
                browser.request(
                    method, path, headers={"Cookie": ADMIN["Cookie"]}, json=body
                ).status_code
                == 403
            )

    with Session(app.state.db) as db:
        assert db.scalars(select(AuditLog)).all() == []
        assert db.scalars(select(Plan)).all() == []


@pytest.mark.parametrize("reference", [Account, Order])
def test_plan_conflicts_roll_back_changes_and_audit(
    panel: tuple[FastAPI, TestClient],
    reference: type[Account] | type[Order],
) -> None:
    app, browser = panel
    first = browser.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS).json()
    second_fields = {**PLAN_FIELDS, "slug": "pro"}
    second = browser.post(ADMIN_PLANS, headers=ADMIN, json=second_fields).json()
    assert (
        browser.post(ADMIN_PLANS, headers=ADMIN, json=second_fields).status_code == 409
    )
    path = f"{ADMIN_PLANS}/{first['id']}"
    assert (
        browser.patch(
            path, headers=ADMIN, json={"slug": second["slug"], "is_public": True}
        ).status_code
        == 409
    )
    with Session(app.state.db) as db, db.begin():
        owner_id = db.scalars(select(User.id).where(User.role == "client")).one()
        if reference is Account:
            db.add(
                Account(owner_user_id=owner_id, plan_id=first["id"], username="client")
            )
        else:
            db.add(
                Order(
                    user_id=owner_id, plan_id=first["id"], primary_domain="client.test"
                )
            )

    assert browser.delete(path, headers=ADMIN).status_code == 409
    assert browser.get(path, headers=ADMIN).json() == first
    with Session(app.state.db) as db:
        assert db.scalars(select(AuditLog.action)).all() == [
            "plan.create",
            "plan.create",
        ]


def test_plan_writes_reject_invalid_values_and_internal_fields(
    panel: tuple[FastAPI, TestClient],
) -> None:
    _, browser = panel
    created = browser.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS).json()
    path = f"{ADMIN_PLANS}/{created['id']}"
    for invalid in [
        {"id": 5},
        {"slug": "bad/slug"},
        {"name": " "},
        {"period": "weekly"},
        {"price_cents": -1},
        {"sort_order": 2**63},
        {"max_sites": True},
        {"features": [1]},
        {"is_public": None},
    ]:
        assert (
            browser.post(
                ADMIN_PLANS, headers=ADMIN, json={**PLAN_FIELDS, **invalid}
            ).status_code
            == 422
        )
        assert browser.patch(path, headers=ADMIN, json=invalid).status_code == 422
    assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == [created]


def test_deleted_plan_id_stays_retired_after_replacement(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    created = browser.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS)
    assert created.status_code == 201
    deleted_id = created.json()["id"]
    deleted_path = f"{ADMIN_PLANS}/{deleted_id}"
    assert browser.delete(deleted_path, headers=ADMIN).status_code == 204

    created = browser.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS)
    assert created.status_code == 201
    replacement = created.json()
    assert replacement["id"] > deleted_id
    assert (
        browser.patch(deleted_path, headers=ADMIN, json={"name": "Updated"}).status_code
        == 404
    )
    assert browser.delete(deleted_path, headers=ADMIN).status_code == 404
    assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == [replacement]
    with Session(app.state.db) as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.action, row.target) for row in rows] == [
            ("plan.create", f"plan:{deleted_id}"),
            ("plan.delete", f"plan:{deleted_id}"),
            ("plan.create", f"plan:{replacement['id']}"),
        ]


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [("features", ["Managed TLS", "\ud800"]), ("description", "\udfff")],
)
def test_plan_writes_reject_unpaired_surrogates(
    panel: tuple[FastAPI, TestClient], field: str, invalid_value: object
) -> None:
    app, browser = panel
    headers = {**ADMIN, "Content-Type": "application/json"}
    public_plan = {**PLAN_FIELDS, "features": ["Café 🔒"]}
    public_fields = {**public_plan, "is_public": True}
    created = browser.post(
        ADMIN_PLANS, headers=headers, content=json.dumps(public_fields)
    )
    assert created.status_code == 201
    plan = created.json()
    path = f"{ADMIN_PLANS}/{plan['id']}"
    for method, url, body in [
        (
            "POST",
            ADMIN_PLANS,
            {**public_fields, "slug": "invalid", field: invalid_value},
        ),
        ("PATCH", path, {"name": "Updated", field: invalid_value}),
    ]:
        response = browser.request(
            method, url, headers=headers, content=json.dumps(body)
        )
        assert response.status_code == 422
        assert field in response.json()["detail"][0]["loc"]

    assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == [plan]
    landing = TestClient(app, base_url="https://example.test")
    assert landing.get(PUBLIC_PLANS).json() == [public_plan]
    assert landing.get(f"{PUBLIC_PLANS}/starter").json() == public_plan
    with Session(app.state.db) as db:
        assert db.scalars(select(AuditLog.action)).all() == ["plan.create"]


def test_plan_migration_preserves_references_and_reserves_audited_ids(
    tmp_path: Path,
) -> None:
    settings = Settings(db_url=f"sqlite:///{tmp_path / 'panel.db'}")
    engine = create_db_engine(settings.db_url, mode="rwc")
    with engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0005")

    old_features = ["Managed TLS", "Café ☕\ud800", r"Literal \ud800"]
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                User(
                    id=1,
                    role="client",
                    email="client@example.test",
                    password_hash="unused",
                    name="Client",
                ),
                Plan(**{**PLAN_FIELDS, "features": old_features}, id=1, is_public=True),
                AuditLog(action="plan.delete", target="plan:5", details={}),
            ]
        )
        db.flush()
        db.execute(
            text(
                "INSERT INTO accounts (owner_user_id, plan_id, username) VALUES (1, 1, 'client')"
            )
        )
        db.add(Order(user_id=1, plan_id=1, primary_domain="client.test"))

    migrate(settings.db_url)

    with Session(engine) as db, db.begin():
        assert db.scalars(select(Account.plan_id)).one() == 1
        assert db.scalars(select(Order.plan_id)).one() == 1
        assert db.scalars(select(AuditLog.target)).one() == "plan:5"
        replacement = Plan(**{**PLAN_FIELDS, "slug": "replacement"})
        db.add(replacement)
        db.flush()
        assert replacement.id > 5

    landing = TestClient(create_app(settings), base_url="https://example.test")
    repaired_plan = {
        **PLAN_FIELDS,
        "features": ["Managed TLS", "Café ☕�", r"Literal \ud800"],
    }
    assert landing.get(PUBLIC_PLANS).json() == [repaired_plan]
    assert landing.get(f"{PUBLIC_PLANS}/starter").json() == repaired_plan
