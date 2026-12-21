import asyncio
import json
import re
from pathlib import Path

import pytest
from alembic import command
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import insert, select, text
from sqlalchemy.orm import Session
from starlette.types import Message, Scope

from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate, migration_config, migration_transaction
from lpanel.main import create_app
from lpanel.middleware import PLAN_BODY_LIMIT
from lpanel.models import Account, AuditLog, Order, Plan, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, plans, site_settings, storefront

ADMIN = {"Cookie": f"{SESSION_COOKIE}=admin; {CSRF_COOKIE}=csrf", CSRF_HEADER: "csrf"}
ADMIN_PLANS = "/api/admin/plans"
PUBLIC_PLANS = "/api/public/plans"
PLAN_FIELDS = {
    "slug": "starter",
    "name": "Starter",
    "description": "Shared hosting",
    "price_cents": 1200,
    "currency": "USD",
    "period": "monthly",
    "disk_mb": 1024,
    "bandwidth_gb": 50,
    "inode_limit": None,
    "dedicated_ips": 0,
    "max_sites": 2,
    "max_databases": 3,
    "features": ["Managed TLS"],
}
LANDING_DEFAULTS = {
    "default_locale": "en",
    "promo_text": None,
    "hero_headline": site_settings.DEFAULT_HEADLINE,
    "hero_subheadline": site_settings.DEFAULT_SUBHEADLINE,
    "featured_plan_slug": None,
    "features": [item.model_dump() for item in site_settings.DEFAULT_FEATURES],
    "faq": [item.model_dump() for item in site_settings.DEFAULT_FAQ],
    "contact_email": None,
    "terms_url": None,
    "privacy_url": None,
}


@pytest.fixture
def panel(tmp_path: Path) -> tuple[FastAPI, TestClient]:
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        landing_domain="example.test",
        brand_name="Example Hosting",
        smtp_from="no-reply@example.test",
        secret_key=SecretStr("fixture-panel-secret"),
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


def test_account_resource_limits_round_trip_and_clear(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    limits = {
        "cpu_percent": 150,
        "memory_max_mb": 512,
        "memory_high_mb": 384,
        "io_weight": 250,
        "io_read_mib_s": 12,
        "io_write_mib_s": 5,
        "tasks_max": 96,
    }
    created = browser.post(
        ADMIN_PLANS,
        headers=ADMIN,
        json={**PLAN_FIELDS, "is_public": True, "resource_limits": limits},
    )
    assert created.status_code == 201
    plan = created.json()
    assert plan["resource_limits"] == limits
    path = f"{ADMIN_PLANS}/{plan['id']}"
    for invalid in (
        {"cpu_percent": True},
        {"io_weight": 10_001},
        {"tasks_max": 31},
        {"memory_max_mb": 127},
        {"memory_high_mb": 63},
        {"io_write_mib_s": "5"},
        {"memory_max_mb": 256, "memory_high_mb": 384},
        {"device": "/dev/sda"},
    ):
        response = browser.patch(
            path,
            headers=ADMIN,
            json={"revision": plan["revision"], "resource_limits": invalid},
        )
        assert response.status_code == 422
    with TestClient(app, base_url="https://example.test") as landing:
        assert "resource_limits" not in landing.get(PUBLIC_PLANS).json()[0]
    response = browser.patch(
        path,
        headers=ADMIN,
        json={"revision": plan["revision"], "resource_limits": None},
    )
    assert response.status_code == 200
    assert response.json()["resource_limits"] is None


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
        content=b'{"name":"Updated","revision":0}'.ljust(PLAN_BODY_LIMIT),
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Updated"


@pytest.mark.parametrize("disk_mb", [0, 2**32])
def test_plan_writes_reject_unsupported_disk_quota(
    panel: tuple[FastAPI, TestClient], disk_mb: int
) -> None:
    app, browser = panel
    create = browser.post(
        ADMIN_PLANS, headers=ADMIN, json={**PLAN_FIELDS, "disk_mb": disk_mb}
    )
    assert create.status_code == 422
    created = browser.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS).json()
    with Session(app.state.db) as db, db.begin():
        db.add(Account(username="tenant", plan_id=created["id"], owner_user_id=2))
    path = f"{ADMIN_PLANS}/{created['id']}"
    update = browser.patch(
        path,
        headers=ADMIN,
        json={"disk_mb": disk_mb, "revision": created["revision"]},
    )
    assert update.status_code == 422
    assert browser.get(path, headers=ADMIN).json() == created


def test_admin_plan_crud_and_audit(panel: tuple[FastAPI, TestClient]) -> None:
    app, browser = panel
    with TestClient(app, base_url="https://example.test") as landing:
        created = browser.post(ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS)
        assert created.status_code == 201
        plan = created.json()
        assert plan == {
            **PLAN_FIELDS,
            "id": plan["id"],
            "reseller_id": None,
            "created_at": plan["created_at"],
            "is_public": False,
            "sort_order": 0,
            "max_cron_jobs": 5,
            "max_domain_attachments": 10,
            "max_db_user_connections": 20,
            "allow_remote_mysql": False,
            "max_remote_mysql_sources": 5,
            "mail_quota_mb": None,
            "laravel_limits": None,
            "runtime_limits": None,
            "resource_limits": None,
            "allow_node": True,
            "allow_python": True,
            "allow_redis": True,
            "ssh_enabled": False,
            "php_allowed_versions": [],
            "php_default_version": None,
            "revision": 0,
        }
        path = f"{ADMIN_PLANS}/{plan['id']}"
        assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == [plan]
        assert browser.get(path, headers=ADMIN).json() == plan
        assert landing.get(f"{PUBLIC_PLANS}/starter").status_code == 404

        changes = {
            "name": "Starter Plus",
            "is_public": True,
            "sort_order": -1,
            "max_cron_jobs": 0,
            "max_domain_attachments": 2,
            "allow_remote_mysql": True,
            "max_remote_mysql_sources": 7,
            "mail_quota_mb": 2048,
        }
        response = browser.patch(path, headers=ADMIN, json={**changes, "revision": 0})
        assert response.status_code == 200
        assert response.json() == {**plan, **changes, "revision": 1}
        detail = landing.get(f"{PUBLIC_PLANS}/starter").json()
        assert re.fullmatch(r"[a-f0-9]{64}", detail.pop("signup_revision"))
        assert detail == {
            **PLAN_FIELDS,
            "name": changes["name"],
        }
        assert (
            browser.patch(
                path, headers=ADMIN, json={"is_public": False, "revision": 1}
            ).status_code
            == 200
        )
        assert landing.get(f"{PUBLIC_PLANS}/starter").status_code == 404

        deleted = browser.delete(path, headers=ADMIN)
        assert deleted.status_code == 204
        assert deleted.content == b""
        assert browser.get(path, headers=ADMIN).status_code == 404
        assert (
            browser.patch(
                path, headers=ADMIN, json={**changes, "revision": 2}
            ).status_code
            == 404
        )
        assert browser.delete(path, headers=ADMIN).status_code == 404

    with Session(app.state.db) as db:
        admin_id = db.scalar(select(User.id).where(User.role == "admin"))
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.action, row.target, row.user_id, row.ip) for row in rows] == [
            (f"plan.{action}", f"plan:{plan['id']}", admin_id, "192.0.2.1")
            for action in ["create", "update", "update", "delete"]
        ]


def test_plan_reorder_checks_revision_membership_and_csrf_before_writing(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    for slug in ("starter", "plus", "pro"):
        assert (
            browser.post(
                ADMIN_PLANS, headers=ADMIN, json=PLAN_FIELDS | {"slug": slug}
            ).status_code
            == 201
        )
    catalog = browser.get(ADMIN_PLANS, headers=ADMIN)
    revision_header = "X-Plan-Order-Revision"
    ids = [plan["id"] for plan in catalog.json()]
    revision = catalog.headers[revision_header]
    body = {"ids": ids[::-1], "revision": revision}
    path = f"{ADMIN_PLANS}/order"
    assert (
        browser.put(path, json=body, headers={"Cookie": ADMIN["Cookie"]}).status_code
        == 403
    )
    client_headers = ADMIN | {"Cookie": ADMIN["Cookie"].replace("=admin", "=client")}
    assert browser.put(path, json=body, headers=client_headers).status_code == 401
    with TestClient(app, base_url="https://panel.example.test") as client:
        assert client.put(path, json=body, headers=ADMIN).status_code == 403
    for invalid in (ids[:-1], [*ids[:-1], ids[0]], [*ids[:-1], ids[-1] + 10]):
        assert (
            browser.put(path, headers=ADMIN, json=body | {"ids": invalid}).status_code
            == 409
        )
        assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == catalog.json()

    changed = browser.put(path, headers=ADMIN, json=body)
    assert changed.status_code == 200, changed.text
    assert [plan["id"] for plan in changed.json()] == ids[::-1]
    assert [plan["sort_order"] for plan in changed.json()] == [0, 1, 2]
    assert changed.headers[revision_header] != revision
    assert browser.put(path, headers=ADMIN, json=body).status_code == 409
    assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == changed.json()
    with Session(app.state.db) as db:
        assert (
            len(
                db.scalars(
                    select(AuditLog).where(AuditLog.action == "plan.reorder")
                ).all()
            )
            == 1
        )


def test_plan_reorder_accepts_catalogs_above_the_edit_body_limit(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    ids = list(range(2**53 - 1100, 2**53))
    with Session(app.state.db) as db, db.begin():
        db.execute(
            insert(Plan),
            [PLAN_FIELDS | {"id": value, "slug": f"plan-{value}"} for value in ids],
        )
    revision = browser.get(ADMIN_PLANS, headers=ADMIN).headers["X-Plan-Order-Revision"]
    body = {"ids": ids[::-1], "revision": revision}
    assert len(json.dumps(body, separators=(",", ":")).encode()) > PLAN_BODY_LIMIT
    changed = browser.put(f"{ADMIN_PLANS}/order", json=body, headers=ADMIN)
    assert changed.status_code == 200, changed.text
    assert [plan["id"] for plan in changed.json()] == ids[::-1]


def test_bulk_reorder_is_atomic_and_accepts_large_catalogs(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    ids = list(range(10000, 13000))
    path = f"{ADMIN_PLANS}/reorder"
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            Plan(**{**PLAN_FIELDS, "slug": f"plan-{id}", "id": id}) for id in ids
        )

    reverse = ids[::-1]
    assert (
        browser.put(path, json={"expected_ids": ids, "ids": reverse}).status_code == 401
    )
    assert (
        browser.put(
            path,
            headers=ADMIN,
            json={"expected_ids": ids, "ids": [*reverse[:-1], reverse[0]]},
        ).status_code
        == 409
    )
    assert (
        browser.put(
            path, headers=ADMIN, json={"expected_ids": ids, "ids": reverse}
        ).status_code
        == 204
    )
    assert (
        browser.put(
            path, headers=ADMIN, json={"expected_ids": ids, "ids": ids}
        ).status_code
        == 409
    )

    with Session(app.state.db) as db:
        ordered = db.execute(
            select(Plan.id, Plan.sort_order).order_by(Plan.sort_order)
        ).all()
        assert ordered == list(zip(reverse, range(len(ids)), strict=True))
        assert db.scalars(select(AuditLog.action)).all() == ["plan.reorder"]


@pytest.mark.parametrize("with_revision", [True, False])
def test_admin_can_reorder_legacy_plan_ids_without_rounding(
    panel: tuple[FastAPI, TestClient], with_revision: bool
) -> None:
    app, browser = panel
    ids = [1, 2**53, 2**53 + 1, 2**63 - 1]
    with Session(app.state.db) as db, db.begin():
        db.execute(
            insert(Plan),
            [PLAN_FIELDS | {"id": value, "slug": f"plan-{value}"} for value in ids],
        )

    catalog = browser.get(ADMIN_PLANS, headers=ADMIN)
    exact_ids = [ids[0], *(str(value) for value in ids[1:])]
    assert [plan["id"] for plan in catalog.json()] == exact_ids
    detail = browser.get(f"{ADMIN_PLANS}/{exact_ids[-1]}", headers=ADMIN)
    assert detail.json()["id"] == exact_ids[-1]
    path = f"{ADMIN_PLANS}/{'order' if with_revision else 'reorder'}"
    body = (
        {"revision": catalog.headers["X-Plan-Order-Revision"]}
        if with_revision
        else {"expected_ids": exact_ids}
    )
    for invalid in (str(2**63), "01", "1e1", True, 1.0):
        assert (
            browser.put(
                path, headers=ADMIN, json=body | {"ids": [*exact_ids[1:], invalid]}
            ).status_code
            == 422
        )
    reordered = browser.put(path, headers=ADMIN, json=body | {"ids": exact_ids[::-1]})
    assert reordered.status_code == (200 if with_revision else 204), reordered.text
    listing = browser.get(ADMIN_PLANS, headers=ADMIN)
    assert [plan["id"] for plan in listing.json()] == exact_ids[::-1]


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
    detail = landing.get(f"{PUBLIC_PLANS}/pro").json()
    assert re.fullmatch(r"[a-f0-9]{64}", detail.pop("signup_revision"))
    assert detail == expected[0]
    hidden = landing.get(f"{PUBLIC_PLANS}/hidden")
    missing = landing.get(f"{PUBLIC_PLANS}/unknown")
    assert hidden.status_code == missing.status_code == 404
    assert hidden.json() == missing.json()
    assert hidden.headers["Cache-Control"] == "no-store"
    assert landing.post(PUBLIC_PLANS, json=PLAN_FIELDS).status_code == 405
    assert landing.get("/api/public/site").json() == {
        **LANDING_DEFAULTS,
        "brand_name": "Example Hosting",
        "panel_url": "https://panel.example.test/",
        "logo_url": None,
        "signups_open": False,
        "csrf_token": None,
    }


def test_admin_settings_persist_for_the_landing_page(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    endpoint = "/api/admin/settings"
    landing = TestClient(app, base_url="https://example.test")
    values = {
        "brand_name": "Updated Hosting",
        "logo_url": "https://assets.example.test/mark.png",
        "signups_open": True,
        "default_locale": "en-GB",
    }

    assert browser.get(endpoint).status_code == 401
    assert landing.put(endpoint, json=values, headers=ADMIN).status_code == 403
    assert (
        browser.put(
            endpoint, json=values, headers={"Cookie": ADMIN["Cookie"]}
        ).status_code
        == 403
    )
    initial = browser.get(endpoint, headers=ADMIN).json()
    assert initial["branding_configured"] and not initial["has_public_plan"]
    assert initial["smtp_sender"] == "no-reply@example.test"
    assert not initial["signups_open"]
    assert initial["revision"] == 0
    save_body = {**values, "revision": initial["revision"]}
    assert (
        browser.put(
            endpoint,
            json={**save_body, "logo_url": "javascript:alert(1)"},
            headers=ADMIN,
        ).status_code
        == 422
    )
    assert (
        browser.post(
            ADMIN_PLANS, json={**PLAN_FIELDS, "is_public": True}, headers=ADMIN
        ).status_code
        == 201
    )
    saved = browser.put(endpoint, json=save_body, headers=ADMIN)
    assert saved.status_code == 200
    assert saved.json() == {
        **LANDING_DEFAULTS,
        **values,
        "brand_color": "#c63131",
        "revision": 1,
        "has_public_plan": True,
        "branding_configured": True,
        "smtp_sender": "no-reply@example.test",
    }

    landing = TestClient(
        create_app(app.state.settings), base_url="https://example.test"
    )
    response = landing.get("/api/public/site")
    token = response.cookies[CSRF_COOKIE]
    assert response.json() == {
        **LANDING_DEFAULTS,
        **values,
        "panel_url": "https://panel.example.test/",
        "csrf_token": token,
    }
    assert response.headers["Cache-Control"] == "no-store"
    with Session(app.state.db) as db:
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == "settings.update")
        ).one()
        assert entry.user_id and entry.details == {
            "signups_open": True,
            "default_locale": "en-GB",
        }


def test_landing_content_is_revisioned_and_public(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    endpoint = "/api/admin/settings"
    landing = TestClient(app, base_url="https://example.test")
    assert (
        browser.post(
            ADMIN_PLANS, json={**PLAN_FIELDS, "is_public": True}, headers=ADMIN
        ).status_code
        == 201
    )
    values = {
        "promo_text": "New plans are available",
        "hero_headline": "A home for <your> site",
        "hero_subheadline": "Manage all your sites from one panel.",
        "featured_plan_slug": "starter",
        "features": [
            {"title": "Free SSL", "text": "Request a certificate.", "icon": "shield"}
        ],
        "faq": [{"question": "Is SSL included?", "answer": "Yes."}],
        "contact_email": "hello+hosting@example.test",
        "terms_url": "https://example.test/terms",
        "privacy_url": "https://example.test/privacy",
    }
    assert (
        browser.put(
            endpoint,
            json={"revision": 0, **values},
            headers={"Cookie": ADMIN["Cookie"]},
        ).status_code
        == 403
    )
    saved = browser.put(endpoint, json={"revision": 0, **values}, headers=ADMIN)
    assert saved.status_code == 200
    assert saved.json()["revision"] == 1
    assert (
        browser.put(
            endpoint, json={"revision": 0, "hero_headline": "Stale copy"}, headers=ADMIN
        ).status_code
        == 409
    )
    public = landing.get("/api/public/site").json()
    assert {key: public[key] for key in values} == values
    assert "revision" not in public

    plan = browser.get(ADMIN_PLANS, headers=ADMIN).json()[0]
    assert (
        browser.patch(
            f"{ADMIN_PLANS}/{plan['id']}",
            json={"is_public": False, "revision": plan["revision"]},
            headers=ADMIN,
        ).status_code
        == 200
    )
    assert landing.get("/api/public/site").json()["featured_plan_slug"] is None
    assert (
        browser.get(endpoint, headers=ADMIN).json()["featured_plan_slug"] == "starter"
    )

    saved = browser.put(
        endpoint,
        json={
            "revision": 1,
            "hero_headline": " ",
            "promo_text": None,
            "features": [],
            "faq": None,
        },
        headers=ADMIN,
    )
    assert saved.status_code == 200
    public = landing.get("/api/public/site").json()
    assert public["hero_headline"] == LANDING_DEFAULTS["hero_headline"]
    assert public["promo_text"] is None
    assert public["features"] == []
    assert public["faq"] == LANDING_DEFAULTS["faq"]


@pytest.mark.parametrize(
    "invalid",
    [
        {"promo_text": "x" * 161},
        {"hero_headline": "x" * 101},
        {"hero_subheadline": "x" * 321},
        {"hero_headline": "\ud800"},
        {"featured_plan_slug": "../secret"},
        {"contact_email": "Display Name <hello@example.test>"},
        {"contact_email": "hello@example.test\r\nBcc: other@example.test"},
        {"terms_url": "http://example.test/"},
        {"privacy_url": "https://user:secret@example.test/"},
        {"privacy_url": "https://example.test/" + "x" * 2083},
        {"features": [{"title": "SSL", "text": "Secure.", "icon": "unknown"}]},
        {"features": [{"title": " ", "text": "Secure.", "icon": "shield"}]},
        {"features": [{"title": "SSL", "text": "Secure.", "icon": "shield"}] * 13},
        {"faq": [{"question": "SSL?", "answer": "x" * 801}]},
        {"faq": [{"question": "SSL?", "answer": "Yes.", "html": True}]},
    ],
)
def test_invalid_landing_settings_are_rejected(
    panel: tuple[FastAPI, TestClient], invalid: dict[str, object]
) -> None:
    _, admin = panel
    body = json.dumps({"revision": 0, **invalid}).encode()
    response = admin.put(
        "/api/admin/settings",
        content=body,
        headers={**ADMIN, "Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert admin.get("/api/admin/settings", headers=ADMIN).json()["revision"] == 0


def test_storefront_metadata_is_rendered_and_escaped(
    panel: tuple[FastAPI, TestClient], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, admin = panel
    landing = TestClient(app, base_url="https://example.test")
    bundle = tmp_path / "web/landing"
    bundle.mkdir(parents=True)
    (bundle / "index.html").write_text(
        "<head><!-- landing metadata --><title>Default</title><!-- /landing metadata -->"
        '<script type="module" src="/assets/index.js"></script></head>',
        encoding="utf-8",
    )
    monkeypatch.setattr(storefront, "release_directory", lambda: tmp_path)
    payload = '</title><script src="/injected.js">'
    assert (
        admin.put(
            "/api/admin/settings",
            json={
                "revision": 0,
                "hero_headline": payload,
                "hero_subheadline": '"> description',
            },
            headers=ADMIN,
        ).status_code
        == 200
    )
    page = landing.get("/api/public/storefront")
    assert page.status_code == 200
    assert page.headers["Content-Type"].startswith("text/html")
    assert page.headers["Cache-Control"] == "no-store"
    assert payload not in page.text
    assert "&lt;/title&gt;&lt;script src=&quot;/injected.js&quot;&gt;" in page.text
    assert (
        '<meta property="og:description" content="&quot;&gt; description">' in page.text
    )
    assert '<meta property="og:url" content="https://example.test/">' in page.text
    assert page.text.count("<script") == 1
    assert landing.head("/api/public/storefront").content == b""
    assert admin.get("/api/public/storefront").status_code == 404


def test_signup_gate_rejects_malformed_json_before_the_route(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, browser = panel
    endpoint = "/api/public/signup"
    landing = TestClient(app, base_url="https://example.test")

    async def receive() -> Message:
        pytest.fail("Closed signups must not read the request body.")

    messages: list[Message] = []

    async def send(message: Message) -> None:
        messages.append(message)

    for path in (endpoint, f"{endpoint}/"):
        scope: Scope = {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [
                (b"host", b"example.test"),
                (b"content-type", b"application/json"),
            ],
        }
        messages.clear()
        asyncio.run(app(scope, receive, send))
        assert messages[0]["status"] == 403
        assert json.loads(messages[1]["body"]) == {
            "detail": "Signups are currently closed."
        }
        assert (
            landing.post(
                path,
                content=b"{malformed",
                headers={"Content-Type": "application/json"},
            ).status_code
            == 403
        )

    saved = browser.put(
        "/api/admin/settings", json={"revision": 0, "signups_open": True}, headers=ADMIN
    )
    assert saved.status_code == 200
    assert (
        landing.post(
            endpoint,
            content=b"{malformed",
            headers={"Content-Type": "application/json"},
        ).status_code
        == 422
    )
    token = landing.get("/api/public/site").json()["csrf_token"]
    assert (
        landing.post(
            endpoint,
            headers={CSRF_HEADER: token},
            json={
                "name": "Alice",
                "email": "alice@example.test",
                "primary_domain": "alice.test",
                "plan_slug": "missing",
            },
        ).status_code
        == 404
    )


def test_stale_branding_save_cannot_reopen_signups(
    panel: tuple[FastAPI, TestClient],
) -> None:
    app, tab_a = panel
    tab_b = TestClient(app, base_url=str(tab_a.base_url))
    endpoint = "/api/admin/settings"
    opened = tab_a.put(
        endpoint, json={"signups_open": True, "revision": 0}, headers=ADMIN
    )
    assert opened.status_code == 200
    stale_settings = tab_b.get(endpoint, headers=ADMIN).json()
    assert stale_settings["signups_open"]
    closed = tab_a.put(
        endpoint,
        json={"revision": opened.json()["revision"], "signups_open": False},
        headers=ADMIN,
    )
    assert closed.status_code == 200
    logo_change = {"logo_url": "https://assets.example.test/stale.png"}
    stale_save = tab_b.put(
        endpoint,
        json={**logo_change, "revision": stale_settings["revision"]},
        headers=ADMIN,
    )
    assert stale_save.status_code == 409
    assert tab_b.put(endpoint, json=logo_change, headers=ADMIN).status_code == 422
    assert tab_a.get(endpoint, headers=ADMIN).json() == closed.json()

    landing = TestClient(app, base_url="https://example.test")
    assert not landing.get("/api/public/site").json()["signups_open"]
    assert landing.post("/api/public/signup", json={}).status_code == 403
    with Session(app.state.db) as db:
        assert (
            len(
                db.scalars(
                    select(AuditLog).where(AuditLog.action == "settings.update")
                ).all()
            )
            == 2
        )

    saved = tab_b.put(
        endpoint,
        json={**logo_change, "revision": closed.json()["revision"]},
        headers=ADMIN,
    )
    assert saved.status_code == 200
    assert saved.json()["logo_url"] == logo_change["logo_url"]
    assert not saved.json()["signups_open"]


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
            path,
            headers=ADMIN,
            json={
                "slug": second["slug"],
                "is_public": True,
                "revision": first["revision"],
            },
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
            plan = db.get_one(Plan, first["id"])
            db.add(
                Order(
                    user_id=owner_id,
                    plan_id=first["id"],
                    plan_snapshot=plans.PlanSnapshot.model_validate(plan).model_dump(),
                    primary_domain="client.test",
                    confirmed_at=auth.utcnow(),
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
        {"max_cron_jobs": -1},
        {"max_cron_jobs": 21},
        {"max_cron_jobs": True},
        {"max_domain_attachments": -1},
        {"max_domain_attachments": 51},
        {"max_domain_attachments": True},
        {"features": [1]},
        {"is_public": None},
        {"laravel_limits": {"memory_mb": 512, "cpu_percent": 75}},
        {"laravel_limits": {"memory_mb": 0, "cpu_percent": 75, "tasks_max": 20}},
        {"laravel_limits": {"memory_mb": 512, "cpu_percent": True, "tasks_max": 20}},
        {"laravel_limits": {"memory_mb": 512, "cpu_percent": 75, "tasks_max": 2**32}},
    ]:
        assert (
            browser.post(
                ADMIN_PLANS, headers=ADMIN, json={**PLAN_FIELDS, **invalid}
            ).status_code
            == 422
        )
        assert (
            browser.patch(
                path, headers=ADMIN, json={"revision": 0, **invalid}
            ).status_code
            == 422
        )
    assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == [created]


@pytest.mark.parametrize("field", ["laravel_limits", "runtime_limits"])
def test_admin_can_configure_and_clear_service_limits(
    panel: tuple[FastAPI, TestClient],
    field: str,
) -> None:
    app, browser = panel
    limits = {"memory_mb": 512, "cpu_percent": 75, "tasks_max": 20}
    if field == "runtime_limits":
        limits["build_minutes"] = 9
    response = browser.post(
        ADMIN_PLANS,
        headers=ADMIN,
        json={**PLAN_FIELDS, "is_public": True, field: limits},
    )
    assert response.status_code == 201, response.text
    created = response.json()
    assert created[field] == limits
    path = f"{ADMIN_PLANS}/{created['id']}"

    with TestClient(app, base_url="https://example.test") as landing:
        public = landing.get(f"{PUBLIC_PLANS}/starter")
        assert public.status_code == 200
        assert field not in public.json()
        assert "revision" not in public.json()
    assert browser.get(path, headers=ADMIN).json() == created
    response = browser.patch(
        path,
        headers=ADMIN,
        json={field: None, "revision": created["revision"]},
    )
    assert response.status_code == 200, response.text
    assert response.json() == {**created, field: None, "revision": 1}


@pytest.mark.parametrize(
    "new_limits", [None, {"memory_mb": 256, "cpu_percent": 50, "tasks_max": 10}]
)
def test_stale_plan_edit_preserves_current_laravel_policy(
    panel: tuple[FastAPI, TestClient], new_limits: dict[str, int] | None
) -> None:
    app, tab_a = panel
    tab_b = TestClient(app, base_url=str(tab_a.base_url))
    original_limits = {"memory_mb": 512, "cpu_percent": 75, "tasks_max": 20}
    created = tab_a.post(
        ADMIN_PLANS,
        headers=ADMIN,
        json={**PLAN_FIELDS, "laravel_limits": original_limits},
    )
    assert created.status_code == 201
    path = f"{ADMIN_PLANS}/{created.json()['id']}"
    stale = tab_b.get(path, headers=ADMIN).json()
    changed = tab_a.patch(
        path,
        headers=ADMIN,
        json={
            "laravel_limits": new_limits,
            "revision": stale["revision"],
        },
    )
    assert changed.status_code == 200
    current = changed.json()
    assert current["laravel_limits"] == new_limits
    assert current["revision"] == stale["revision"] + 1

    description = {"description": "Updated from the second tab"}
    assert (
        tab_b.patch(
            path, headers=ADMIN, json={**description, "revision": stale["revision"]}
        ).status_code
        == 409
    )

    policy_edit = {"laravel_limits": original_limits, "name": "Stale plan name"}
    stale_patch = {**policy_edit, "revision": stale["revision"]}
    assert tab_b.patch(path, headers=ADMIN, json=stale_patch).status_code == 409
    assert tab_b.patch(path, headers=ADMIN, json=policy_edit).status_code == 422
    assert (
        tab_b.patch(path, headers=ADMIN, json={"laravel_limits": None}).status_code
        == 422
    )
    assert tab_a.get(path, headers=ADMIN).json() == current
    with Session(app.state.db) as db:
        assert db.scalars(select(AuditLog.action).order_by(AuditLog.id)).all() == [
            "plan.create",
            "plan.update",
        ]

    saved = tab_b.patch(
        path, headers=ADMIN, json={**description, "revision": current["revision"]}
    )
    assert saved.status_code == 200
    assert saved.json() == {
        **current,
        **description,
        "revision": current["revision"] + 1,
    }
    restored = tab_a.patch(
        path,
        headers=ADMIN,
        json={
            "laravel_limits": original_limits,
            "revision": saved.json()["revision"],
        },
    )
    assert restored.status_code == 200
    assert restored.json()["laravel_limits"] == original_limits
    assert tab_b.patch(path, headers=ADMIN, json=stale_patch).status_code == 409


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
        browser.patch(
            deleted_path, headers=ADMIN, json={"name": "Updated", "revision": 0}
        ).status_code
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
        (
            "PATCH",
            path,
            {"name": "Updated", "revision": plan["revision"], field: invalid_value},
        ),
    ]:
        response = browser.request(
            method, url, headers=headers, content=json.dumps(body)
        )
        assert response.status_code == 422
        assert field in response.json()["detail"][0]["loc"]

    assert browser.get(ADMIN_PLANS, headers=ADMIN).json() == [plan]
    landing = TestClient(app, base_url="https://example.test")
    assert landing.get(PUBLIC_PLANS).json() == [public_plan]
    detail = landing.get(f"{PUBLIC_PLANS}/starter").json()
    assert re.fullmatch(r"[a-f0-9]{64}", detail.pop("signup_revision"))
    assert detail == public_plan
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
        db.execute(
            text(
                "INSERT INTO users (id, role, email, password_hash, name) "
                "VALUES (1, 'client', 'client@example.test', 'unused', 'Client')"
            )
        )
        db.add(AuditLog(action="plan.delete", target="plan:5", details={}))
        db.execute(
            text("""
                INSERT INTO plans (
                    id, slug, name, description, price_cents, currency, period,
                    disk_mb, bandwidth_gb, max_sites, max_databases, features, is_public
                ) VALUES (
                    1, :slug, :name, :description, :price_cents, :currency, :period,
                    :disk_mb, :bandwidth_gb, :max_sites, :max_databases, :features, 1
                )
                """),
            {**PLAN_FIELDS, "features": json.dumps(old_features)},
        )
        db.execute(
            text("""
                INSERT INTO plans (
                    id, slug, name, description, price_cents, currency, period,
                    disk_mb, bandwidth_gb, max_sites, max_databases, features, is_public
                ) VALUES (
                    2, 'legacy-null', :name, :description, :price_cents, :currency, :period,
                    :disk_mb, :bandwidth_gb, :max_sites, :max_databases, 'null', 0
                )
                """),
            PLAN_FIELDS,
        )
        db.execute(
            text(
                "INSERT INTO accounts (owner_user_id, plan_id, username) VALUES (1, 1, 'client')"
            )
        )
        db.execute(
            text(
                "INSERT INTO orders (user_id, plan_id, primary_domain) VALUES (1, 1, 'client.test')"
            )
        )

    migrate(settings.db_url)

    with Session(engine) as db, db.begin():
        assert db.get_one(Plan, 2).features == []
        existing = db.get_one(Plan, 1)
        assert existing.laravel_limits is None
        assert existing.revision == 0
        assert existing.max_cron_jobs == 5
        assert db.scalars(select(Account.plan_id)).one() == 1
        assert db.scalars(select(Order.plan_id)).one() == 1
        assert db.scalars(select(AuditLog.target)).one() == "plan:5"
        assert db.get_one(Plan, 1).max_db_user_connections == 20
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


def test_admin_can_set_hosted_runtime_permissions(
    panel: tuple[FastAPI, TestClient],
) -> None:
    _app, browser = panel
    response = browser.post(
        ADMIN_PLANS,
        headers=ADMIN,
        json={
            **PLAN_FIELDS,
            "allow_node": False,
            "allow_python": True,
            "allow_redis": False,
        },
    )
    assert response.status_code == 201, response.text
    plan = response.json()
    assert [plan[key] for key in ("allow_node", "allow_python", "allow_redis")] == [
        False,
        True,
        False,
    ]
    edited = browser.patch(
        f"{ADMIN_PLANS}/{plan['id']}",
        headers=ADMIN,
        json={"revision": plan["revision"], "allow_node": True, "allow_python": False},
    )
    assert edited.status_code == 200, edited.text
    assert [
        edited.json()[key] for key in ("allow_node", "allow_python", "allow_redis")
    ] == [True, False, False]


def test_admin_plan_php_changes_validate_installed_default_and_revision(
    panel: tuple[FastAPI, TestClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    from lpanel.services import php_policy

    async def installed(*_args: object, **_kwargs: object) -> tuple[list[str], str]:
        return ["8.5", "8.6"], "8.5"

    monkeypatch.setattr(php_policy, "installed", installed)
    _, browser = panel
    assert (
        browser.post(
            ADMIN_PLANS,
            headers=ADMIN,
            json={
                **PLAN_FIELDS,
                "php_allowed_versions": ["8.5"],
                "php_default_version": "8.6",
            },
        ).status_code
        == 409
    )
    assert (
        browser.post(
            ADMIN_PLANS,
            headers=ADMIN,
            json={
                **PLAN_FIELDS,
                "php_allowed_versions": ["8.3"],
            },
        ).status_code
        == 409
    )
    accepted = browser.post(
        ADMIN_PLANS,
        headers=ADMIN,
        json={
            **PLAN_FIELDS,
            "php_allowed_versions": ["8.5", "8.6"],
            "php_default_version": "8.6",
        },
    )
    assert accepted.status_code == 201, accepted.text
    row = accepted.json()
    path = f"{ADMIN_PLANS}/{row['id']}"
    patch = {
        "revision": row["revision"],
        "php_allowed_versions": ["8.5"],
        "php_default_version": "8.5",
    }
    assert (
        browser.patch(
            path, headers={**ADMIN, CSRF_HEADER: "wrong"}, json=patch
        ).status_code
        == 403
    )
    updated = browser.patch(path, headers=ADMIN, json=patch)
    assert updated.status_code == 200, updated.text
    assert updated.json()["php_allowed_versions"] == ["8.5"]
    assert updated.json()["php_default_version"] == "8.5"
    assert browser.patch(path, headers=ADMIN, json=patch).status_code == 409


def test_php_policy_migration_preserves_legacy_plans_and_accounts(
    tmp_path: Path,
) -> None:
    url = f"sqlite:///{tmp_path / 'php-policy.db'}"
    engine = create_db_engine(url, mode="rwc")
    with migration_transaction(engine) as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0071")
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO plans (id, slug, name, description, price_cents, currency, period, "
                "disk_mb, bandwidth_gb, max_sites, max_databases, features) "
                "VALUES (1, 'legacy', 'Legacy', '', 0, 'USD', 'monthly', 512, 10, 2, 1, '[]')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO users (id, email, role, name, password_hash) "
                "VALUES (1, 'legacy@example.test', 'client', 'Legacy', '')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO accounts (id, owner_user_id, plan_id, username) VALUES (1, 1, 1, 'legacy')"
            )
        )
    migrate(url)
    with Session(engine) as db:
        plan = db.get_one(Plan, 1)
        assert plan.php_allowed_versions is None
        assert plan.php_default_version is None
        assert db.get_one(Account, 1).php_cli_version is None
