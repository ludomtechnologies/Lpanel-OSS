import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import monotonic_ns

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import event, select
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session

from lpanel.agent import AgentCommandFailedError
from lpanel.config import Settings
from lpanel.db import migrate
from lpanel.main import create_app
from lpanel.models import (
    Account,
    AuditLog,
    Database,
    EmailToken,
    Job,
    Order,
    Plan,
    Setting,
    Site,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import (
    admin as admin_service,
)
from lpanel.services import (
    appinstall,
    auth,
    client_budgets,
    databases,
    jobs,
    phpmyadmin,
    plans,
    sites,
    ssl,
)

BASE = "/api/client"
ORIGIN = "https://panel.example.test"
PASSWORD = "original test password"


def headers(token: str = "alice") -> dict[str, str]:
    return {
        "Cookie": f"{SESSION_COOKIE}={token}; {CSRF_COOKIE}={token}-csrf",
        CSRF_HEADER: f"{token}-csrf",
    }


def assign_domain(
    app: FastAPI, domain: str, *, account_id: int = 1, approved: bool = True
) -> None:
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    response = admin.put(
        "/api/admin/sites/domain-assignments",
        json={"account_id": account_id, "domain": domain, "approved": approved},
    )
    assert response.status_code == 204, response.text


@pytest.fixture
def app(tmp_path: Path, fake_agent: FakeAgent) -> FastAPI:
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        agent_socket=fake_agent.socket_path,
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        license_dev="1",
        license_token_file=tmp_path / "license.token",
        secret_key="test-secret",
    )
    migrate(settings.db_url)
    app = create_app(settings)
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            [
                User(
                    id=1,
                    email="alice@example.test",
                    name="Alice",
                    role="client",
                    password_hash=auth.password_hasher.hash(PASSWORD),
                ),
                User(
                    id=2,
                    email="bob@example.test",
                    name="Bob",
                    role="client",
                    password_hash="unused",
                ),
                User(
                    id=3,
                    username="admin",
                    name="Admin",
                    role="admin",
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
                    max_sites=2,
                    max_databases=1,
                    is_public=False,
                ),
            ]
        )
        db.flush()
        db.add_all(
            [
                Account(
                    id=1,
                    owner_user_id=1,
                    plan_id=1,
                    username="alice",
                    provisioned_disk_mb=512,
                ),
                Account(id=2, owner_user_id=2, plan_id=1, username="bob"),
            ]
        )
        db.flush()
        db.add_all(
            [
                Site(id=2, account_id=2, domain="bob.example.test", php_version="8.3"),
                Database(id=2, account_id=2, name="bob_prod", db_user="bob_prod"),
                Job(id=2, account_id=2, kind="ssl.issue", params={}, status="ok"),
                EmailToken(
                    user_id=1,
                    kind="reset",
                    token_hash=auth.token_hash("reset"),
                    expires_at=auth.utcnow() + auth.EMAIL_TOKEN_LIFETIME,
                ),
            ]
        )
        for user_id, token in [(1, "alice"), (1, "other"), (2, "bob"), (3, "admin")]:
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=auth.token_hash(token),
                    csrf_token=f"{token}-csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )
    return app


APP_INSTALL = {
    "app": "joomla",
    "version": "5.4.10",
    "path": "/cms",
    "admin_user": "site-admin",
    "admin_email": "admin@EXAMPLE.TEST",
}
LARAVEL_INSTALL = {"app": "laravel", "version": "^12.0"}
LARAVEL_LIMITS = {"memory_mb": 192, "cpu_percent": 40, "tasks_max": 19}


def test_admin_database_list_includes_app_install_reservations(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    index = tmp_path / "index.php"
    index.touch()
    monkeypatch.setattr(phpmyadmin, "PMA_INDEX", index)

    client = TestClient(app, base_url=ORIGIN, headers=headers())
    assert (
        client.post(BASE + "/sites/1/appinstall", json=APP_INSTALL).status_code == 202
    )
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    path = "/api/admin/databases"
    response = admin.get(path)
    assert response.status_code == 200, response.text
    existing, reserved = response.json()
    assert existing["name"] == "bob_prod" and existing["phpmyadmin_available"]
    assert reserved["account_id"] == 1 and reserved["pending_action"] == "appinstall"
    assert reserved["phpmyadmin_available"] is False
    detail = f"{path}/{reserved['id']}"
    assert admin.get(detail).json()["pending_action"] == "appinstall"
    assert admin.delete(detail).status_code == 409
    assert admin.post(f"{detail}/reset-password").status_code == 409
    assert admin.post(f"{detail}/reconcile").status_code == 409
    client_response = client.get(BASE + "/databases")
    assert client_response.status_code == 200
    (client_reserved,) = client_response.json()
    assert client_reserved["pending_action"] == "appinstall"
    assert client_reserved["phpmyadmin_available"] is False
    assert client.delete(f"{BASE}/databases/{reserved['id']}").status_code == 409
    assert fake_agent.calls == []


@pytest.mark.parametrize("when", ["before_tools", "during_tools"])
def test_disabled_install_owner_cannot_provision(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    queued = browser.post(
        BASE + "/sites/1/appinstall",
        json={**APP_INSTALL, "app": "wordpress", "version": "6.8.2"},
    )
    assert queued.status_code == 202
    job_id = int(queued.json()["job_id"])
    calls = []

    def disable() -> None:
        with Session(app.state.db) as db:
            admin_service.disable_user(db, 1)

    async def agent_call(op, *args, **kwargs):
        calls.append(op)
        assert op == "tools.ensure"
        disable()
        return {}

    monkeypatch.setattr(app.state.agent, "call", agent_call)
    if when == "before_tools":
        disable()
    claimed = jobs.claim_next_job(app.state.db)
    assert claimed is not None and claimed.id == job_id
    outcome = asyncio.run(
        appinstall.run_job(
            app.state.db, app.state.agent, "test-secret", app.state.license, claimed
        )
    )
    jobs.finish_job(app.state.db, job_id, outcome)
    assert calls == (["tools.ensure"] if when == "during_tools" else [])
    with Session(app.state.db) as db:
        job = db.get_one(Job, job_id)
        assert job.status == "failed" and "active client" in (job.error or "")
        assert job.app_install_credential is None
        assert job.app_install_handoff is None
        assert db.get(Database, job.params["database_id"]) is None


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("suspend", "hosting account"),
        ("delete", "hosting account"),
        ("move_site", "site is unavailable"),
        ("restrict_license", "license"),
    ],
)
def test_install_dispatch_checks_current_account_site_and_license(
    app: FastAPI, fake_agent: FakeAgent, change: str, reason: str
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    queued = browser.post(BASE + "/sites/1/appinstall", json=APP_INSTALL)
    assert queued.status_code == 202
    job = jobs.claim_next_job(app.state.db)
    assert job is not None and str(job.id) == queued.json()["job_id"]
    with Session(app.state.db) as db, db.begin():
        if change == "suspend":
            db.get_one(Account, 1).status = "suspended"
        elif change == "delete":
            db.get_one(Account, 1).deletion_pending = True
        elif change == "move_site":
            db.get_one(Site, 1).account_id = 2
        else:
            app.state.license.dev = False

    async def dispatch() -> None:
        async with fake_agent.serve():
            outcome = await appinstall.run_job(
                app.state.db, app.state.agent, "test-secret", app.state.license, job
            )
            jobs.finish_job(app.state.db, job.id, outcome)

    asyncio.run(dispatch())
    assert fake_agent.calls == []
    with Session(app.state.db) as db:
        finished = db.get_one(Job, job.id)
        assert finished.status == "failed" and reason in (finished.error or "")
        assert db.get(Database, job.params["database_id"]) is None


@pytest.mark.parametrize(
    "dispatch_limits", [{"memory_mb": 128, "cpu_percent": 25, "tasks_max": 15}, None]
)
def test_laravel_install_uses_current_account_plan_limits(
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
    dispatch_limits: dict[str, int] | None,
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    endpoint = BASE + "/sites/1/appinstall"
    assert browser.post(endpoint, json=LARAVEL_INSTALL).status_code == 409
    assert browser.get(BASE + "/accounts").json()[0]["database_count"] == 0
    with Session(app.state.db) as db:
        assert db.scalar(select(Job.id).where(Job.kind == appinstall.INSTALL)) is None

    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    plan_path = "/api/admin/plans/1"
    initial_plan = admin.get(plan_path)
    assert initial_plan.status_code == 200, initial_plan.text
    configured_plan = admin.patch(
        plan_path,
        json={
            "laravel_limits": LARAVEL_LIMITS,
            "revision": initial_plan.json()["revision"],
        },
    )
    assert configured_plan.status_code == 200, configured_plan.text
    assert (
        browser.post(
            endpoint, json={**LARAVEL_INSTALL, "queue_limits": LARAVEL_LIMITS}
        ).status_code
        == 422
    )
    response = browser.post(endpoint, json=LARAVEL_INSTALL)
    assert response.status_code == 202, response.text
    job_id = int(response.json()["job_id"])

    # Older queued jobs carry fixed values. Dispatch must ignore them.
    with Session(app.state.db) as db, db.begin():
        job = db.get_one(Job, job_id)
        params = job.params["agent_params"]
        assert isinstance(params, dict) and "queue_limits" not in params
        job.params = {
            **job.params,
            "agent_params": {
                **params,
                "queue_limits": {"memory_mb": 256, "cpu_percent": 50, "tasks_max": 32},
            },
        }

    calls = []

    async def agent_call(op, params=None, **kwargs):
        calls.append(op)
        if op == "tools.ensure":
            response = admin.patch(
                plan_path,
                json={
                    "laravel_limits": dispatch_limits,
                    "revision": configured_plan.json()["revision"],
                },
            )
            assert response.status_code == 200, response.text
            return {}
        assert op == appinstall.INSTALL and dispatch_limits is not None
        assert params["queue_limits"] == dispatch_limits
        return {
            "app": "laravel",
            "version": "v12.0.0",
            "path": "/",
            "database": params["db_name"],
        }

    monkeypatch.setattr(app.state.agent, "call", agent_call)
    claimed = jobs.claim_next_job(app.state.db)
    assert claimed is not None and claimed.id == job_id
    outcome = asyncio.run(
        appinstall.run_job(
            app.state.db, app.state.agent, "test-secret", app.state.license, claimed
        )
    )
    jobs.finish_job(app.state.db, job_id, outcome)
    final = browser.get(BASE + f"/jobs/{job_id}").json()
    if dispatch_limits is None:
        assert calls == ["tools.ensure"]
        assert final["status"] == "failed" and "hosting plan" in final["error"]
        assert browser.get(BASE + "/accounts").json()[0]["database_count"] == 0
    else:
        assert calls == ["tools.ensure", appinstall.INSTALL]
        assert final["status"] == "ok"


@pytest.mark.parametrize("fails", [False, True])
def test_client_install_job_reserves_a_database_and_displays_progress(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    endpoint = BASE + "/sites/1/appinstall"
    assert (
        browser.post(endpoint, json=APP_INSTALL, headers={CSRF_HEADER: ""}).status_code
        == 403
    )
    assert (
        browser.post(endpoint, json={**APP_INSTALL, "path": "/../escape"}).status_code
        == 422
    )
    assert (
        browser.post(
            endpoint, json={**APP_INSTALL, "password": "unexpected"}
        ).status_code
        == 422
    )
    response = browser.post(endpoint, json=APP_INSTALL)
    assert response.status_code == 202, response.text
    assert response.headers["cache-control"] == "no-store"
    job_id = int(response.json()["job_id"])
    password = response.json()["password"]
    assert isinstance(password, str) and 12 <= len(password) <= 72
    assert browser.post(endpoint, json=APP_INSTALL).status_code == 409
    assert browser.delete(BASE + "/sites/1").status_code == 409
    assert (
        browser.get(BASE + f"/jobs/{job_id}", headers=headers("bob")).status_code == 404
    )

    with Session(app.state.db) as db:
        queued = db.get(Job, job_id)
        assert queued is not None and password not in str(queued.params)
        assert (
            queued.app_install_credential
            and password not in queued.app_install_credential
        )
        database = db.get(Database, queued.params["database_id"])
        assert database is not None and database.pending_action == "appinstall"
        db_name = database.name
    assert browser.get(BASE + "/accounts").json()[0]["database_count"] == 1
    assert browser.get(BASE + "/sites").json()[0]["app_install_job_id"] == str(job_id)

    async def agent_call(op, params, *, stdin, on_progress):
        assert op == "appinstall.run"
        assert stdin == password and password not in str(params)
        assert params["admin_email"] == "admin@example.test"
        assert params["site_id"] == {"user": "alice", "domain": "alice.example.test"}
        assert params["db_name"] == db_name
        await on_progress(3, "create_database")
        progress = browser.get(BASE + f"/jobs/{job_id}")
        assert progress.json()["result"] == {"phase": "create_database", "step": 3}
        assert password not in progress.text
        if fails:
            await on_progress(0, "rollback")
            assert (
                browser.get(BASE + f"/jobs/{job_id}").json()["result"]["phase"]
                == "rollback"
            )
            await on_progress(0, "rollback_complete")
            raise AgentCommandFailedError(f"An error could mention {password}")
        return {
            "app": "joomla",
            "version": "5.4.10",
            "path": "/cms",
            "database": db_name,
        }

    monkeypatch.setattr(app.state.agent, "call", agent_call)
    claimed = jobs.claim_next_job(app.state.db)
    assert claimed is not None and claimed.id == job_id
    outcome = asyncio.run(
        appinstall.run_job(
            app.state.db,
            app.state.agent,
            "test-secret",
            app.state.license,
            claimed,
        )
    )
    jobs.finish_job(app.state.db, job_id, outcome)
    final = browser.get(BASE + f"/jobs/{job_id}")
    assert password not in final.text
    assert final.json()["status"] == ("failed" if fails else "ok")
    assert final.json()["result"] == (
        {"phase": "rollback_complete"}
        if fails
        else {"app": "joomla", "path": "/cms", "version": "5.4.10"}
    )
    assert browser.get(BASE + "/accounts").json()[0]["database_count"] == (
        0 if fails else 1
    )
    with Session(app.state.db) as db:
        completed = db.get(Job, job_id)
        assert completed is not None and completed.app_install_credential is None
        reservation = db.scalar(select(Database).where(Database.name == db_name))
        assert (
            (reservation is None) if fails else (reservation.pending_operation is None)
        )
        assert db.scalar(
            select(AuditLog.id).where(
                AuditLog.action == "job.enqueue", AuditLog.target == f"job:{job_id}"
            )
        )


@pytest.mark.parametrize("final_state", ["installed", "absent"])
def test_interrupted_install_keeps_its_reservation_until_the_agent_settles(
    app: FastAPI,
    fake_agent: FakeAgent,
    final_state: str,
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    endpoint = BASE + "/sites/1/appinstall"
    app.state.license.dev = False
    assert browser.post(endpoint, json=APP_INSTALL).status_code == 402
    app.state.license.dev = True
    assert (
        browser.post(endpoint, json={**LARAVEL_INSTALL, "path": "/app"}).status_code
        == 422
    )
    queued = browser.post(endpoint, json=APP_INSTALL)
    assert queued.status_code == 202
    job = jobs.claim_next_job(app.state.db)
    assert job is not None

    async def recover() -> None:
        async with fake_agent.serve():
            if final_state == "absent":
                fake_agent.queue_error("config_test_failed", "Sensitive agent error")
            else:
                fake_agent.queue_response(b"")
            outcome = await appinstall.run_job(
                app.state.db, app.state.agent, "test-secret", app.state.license, job
            )
            assert outcome.reconcile
            with Session(app.state.db) as db, db.begin():
                interrupted = db.get_one(Job, job.id)
                # Simulate the dispatch fence having elapsed and a new worker.
                interrupted.params = {**interrupted.params, "dispatch_deadline_ns": 1}
            restarted = jobs.recover_interrupted_jobs(
                app.state.db, (appinstall.INSTALL,)
            )
            (running,) = restarted
            fake_agent.queue_result({"state": "pending"})
            fake_agent.queue_result({"state": final_state})
            pending = await appinstall.recover(app.state.db, app.state.agent, running)
            assert pending is None
            assert browser.get(BASE + "/accounts").json()[0]["database_count"] == 1
            assert browser.delete(BASE + "/sites/1").status_code == 409
            settled = await appinstall.recover(app.state.db, app.state.agent, running)
            assert settled is not None
            jobs.finish_job(app.state.db, job.id, settled)
            if final_state == "installed":
                fake_agent.queue_result({"deleted": True})
                deleted = await asyncio.to_thread(browser.delete, BASE + "/sites/1")
                assert deleted.status_code == 204, deleted.text

    asyncio.run(recover())
    expected = [appinstall.INSTALL, "appinstall.status", "appinstall.status"]
    if final_state == "installed":
        expected.append("site.delete")
    assert [call["op"] for call in fake_agent.calls] == expected
    final = browser.get(BASE + f"/jobs/{job.id}").json()
    assert final["status"] == ("ok" if final_state == "installed" else "failed")
    assert final["error"] == (
        None
        if final_state == "installed"
        else "The server configuration could not be applied."
    )
    assert browser.get(BASE + "/accounts").json()[0]["database_count"] == (
        final_state == "installed"
    )


@pytest.mark.parametrize("state", ["queued", "completed", "expired"])
def test_app_install_password_handoff_is_one_use_and_expires(
    app: FastAPI, fake_agent: FakeAgent, state: str
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    queued = browser.post(BASE + "/sites/1/appinstall", json=APP_INSTALL)
    assert queued.status_code == 202
    job_id = int(queued.json()["job_id"])
    password = queued.json()["password"]
    job_path = BASE + f"/jobs/{job_id}"
    password_path = job_path + "/appinstall/password"

    if state == "completed":
        job = jobs.claim_next_job(app.state.db)
        assert job is not None and job.id == job_id

        async def complete() -> None:
            async with fake_agent.serve():
                fake_agent.queue_result(
                    {
                        "app": "joomla",
                        "version": "5.4.10",
                        "path": "/cms",
                        "database": job.params["agent_params"]["db_name"],
                    }
                )
                outcome = await appinstall.run_job(
                    app.state.db, app.state.agent, "test-secret", app.state.license, job
                )
                jobs.finish_job(app.state.db, job_id, outcome)

        asyncio.run(complete())
        assert browser.get(job_path).json()["status"] == "ok"
    elif state == "expired":
        with Session(app.state.db) as db, db.begin():
            db.get_one(Job, job_id).app_install_handoff_expires_at = auth.utcnow()
        appinstall.purge_expired_passwords(app.state.db)

    view = browser.get(job_path)
    assert view.json()["app_install_password_available"] is (state != "expired")
    assert password not in view.text
    assert browser.post(password_path, headers=headers("bob")).status_code == 404
    assert browser.post(password_path, headers={CSRF_HEADER: ""}).status_code == 403
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = sorted(
            pool.map(lambda _: browser.post(password_path), range(2)),
            key=lambda response: response.status_code,
        )
    assert second.status_code == 404
    if state == "expired":
        assert first.status_code == 404
    else:
        assert first.status_code == 200
        assert first.json() == {"password": password}
        assert first.headers["cache-control"] == "no-store"
    assert browser.get(job_path).json()["app_install_password_available"] is False
    with Session(app.state.db) as db:
        job = db.get_one(Job, job_id)
        assert job.app_install_handoff is None
        assert job.app_install_handoff_expires_at is None
        assert (job.app_install_credential is None) is (state == "completed")


@pytest.mark.parametrize("restricted", [False, True])
def test_every_client_resource_route_hides_other_clients(
    app: FastAPI, fake_agent: FakeAgent, restricted: bool
) -> None:
    app.state.license.dev = not restricted
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    for method, path, body in [
        ("POST", "/sites", {"account_id": 2, "domain": "new.example.test"}),
        (
            "POST",
            "/databases",
            {"account_id": 2, "name": "bob_new", "db_user": "bob_new"},
        ),
        ("DELETE", "/sites/2", None),
        ("PATCH", "/sites/2/php", {"php_version": "8.4"}),
        ("DELETE", "/databases/2", None),
        ("POST", "/sites/2/ssl", None),
        ("POST", "/sites/2/appinstall", {"app": "laravel", "version": "^12.0"}),
        (
            "POST",
            "/orders/upgrade",
            {"account_id": 2, "plan_slug": "starter", "plan_revision": "a" * 64},
        ),
        ("GET", "/jobs/2", None),
    ]:
        response = browser.request(method, BASE + path, json=body)
        if body is not None and "account_id" in body:
            missing = browser.request(
                method, BASE + path, json={**body, "account_id": 99}
            )
        else:
            missing = browser.request(
                method, BASE + path.replace("/2", "/99"), json=body
            )
        assert response.status_code == missing.status_code == 404, (method, path)
        assert response.json() == missing.json()

    for path in ("/accounts", "/sites", "/databases"):
        response = browser.get(BASE + path)
        assert response.status_code == 200
        assert all(item.get("account_id", item["id"]) == 1 for item in response.json())
        assert "bob" not in response.text
    for path in ("/me", "/profile"):
        assert "alice@example.test" in browser.get(BASE + path).text
        assert "bob" not in browser.get(BASE + path).text
    options = browser.get(f"{BASE}/upgrade-options")
    assert [item["account_id"] for item in options.json()["accounts"]] == [1]
    assert options.json()["replacement"] is None
    assert fake_agent.calls == []
    with Session(app.state.db) as db:
        assert db.scalars(select(AuditLog)).first() is None


def test_upgrade_order_is_unique_and_applies_only_to_its_existing_account(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.get_one(User, 1).email_verified_at = auth.utcnow()
        starter = plans.PlanSnapshot.model_validate(db.get_one(Plan, 1))
        for slug, overrides in (
            ("plus", {"max_sites": 4, "max_databases": 3}),
            ("smaller", {"max_databases": 0, "max_sites": 4}),
            ("private", {"max_sites": 4, "is_public": False}),
        ):
            values = starter.model_dump(exclude={"id"})
            values.update(slug=slug, name=slug.title(), description="", is_public=True)
            values.update(overrides)
            db.add(Plan(**values))

    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    options = browser.get(f"{BASE}/upgrade-options")
    assert options.status_code == 200, options.text
    assert options.headers["cache-control"] == "no-store"
    (account,) = options.json()["accounts"]
    assert account["provisioned_disk_mb"] == 512
    (plus,) = account["plans"]
    assert plus["slug"] == "plus" and account["pending_order_id"] is None
    assert "id" not in plus
    path = f"{BASE}/orders/upgrade"
    body = {
        "account_id": 1,
        "plan_slug": plus["slug"],
        "plan_revision": plus["plan_revision"],
    }
    assert (
        browser.post(path, json=body, headers={CSRF_HEADER: "wrong"}).status_code == 403
    )
    assert (
        browser.post(path, json=body | {"plan_revision": "a" * 64}).status_code == 409
    )
    app.state.license.dev = False
    assert browser.post(path, json=body).status_code == 402
    app.state.license.dev = True
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: browser.post(path, json=body), range(2)))
    assert sorted(response.status_code for response in responses) == [201, 409]
    order_id = next(
        response.json()["id"] for response in responses if response.status_code == 201
    )
    options = browser.get(f"{BASE}/upgrade-options").json()
    assert options["accounts"][0]["pending_order_id"] == order_id
    assert browser.get(f"{BASE}/accounts").json()[0]["plan"]["slug"] == "starter"
    (review,) = admin.get("/api/admin/orders").json()
    assert review["upgrade_account_id"] == 1 and review["status"] == "pending"

    path = f"/api/admin/orders/{order_id}/approve"
    decision = {"revision": review["revision"]}
    assert (
        admin.post(path, json={"revision": review["revision"] + 1}).status_code == 409
    )
    with Session(app.state.db) as db, db.begin():
        changed = db.scalar(select(Plan).where(Plan.slug == "plus"))
        assert changed is not None
        changed.price_cents = 50
    assert admin.post(path, json=decision).status_code == 409
    assert (
        admin.post(f"/api/admin/orders/{order_id}/reject", json=decision).status_code
        == 204
    )
    (updated,) = browser.get(f"{BASE}/upgrade-options").json()["accounts"][0]["plans"]
    new_order = browser.post(
        f"{BASE}/orders/upgrade",
        json=body | {"plan_revision": updated["plan_revision"]},
    )
    assert new_order.status_code == 201
    new_review = admin.get("/api/admin/orders").json()[0]
    assert new_review["id"] == new_order.json()["id"]
    app.state.license.dev = False
    approved = admin.post(
        f"/api/admin/orders/{new_review['id']}/approve",
        json={"revision": new_review["revision"]},
    )
    assert approved.status_code == 202, approved.text
    job_path = f"{BASE}/jobs/{approved.json()['job_id']}"
    assert browser.get(job_path).json()["status"] == "ok"
    assert browser.get(job_path, headers=headers("bob")).status_code == 404
    with Session(app.state.db) as db:
        assert db.get_one(Order, new_review["id"]).status == "provisioned"
        assert db.get_one(Account, 1).plan_id == new_review["plan_id"]
        assert db.get_one(Account, 2).plan_id == 1
        assert db.scalars(
            select(AuditLog.action).where(
                AuditLog.target == f"order:{new_review['id']}"
            )
        ).all() == ["order.upgrade_requested", "order.upgrade_approve"]
    assert (
        browser.get(f"{BASE}/upgrade-options").json()["accounts"][0]["pending_order_id"]
        is None
    )
    assert fake_agent.calls == []


@pytest.mark.parametrize("provisioned_disk_mb", [512, None])
def test_upgrade_cannot_promise_disk_beyond_the_provisioned_allowance(
    app: FastAPI, fake_agent: FakeAgent, provisioned_disk_mb: int | None
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.get_one(User, 1).email_verified_at = auth.utcnow()
        db.get_one(Account, 1).provisioned_disk_mb = provisioned_disk_mb
        current = plans.PlanSnapshot.model_validate(db.get_one(Plan, 1))
        values = current.model_dump(exclude={"id"})
        values.update(
            slug="larger", name="Larger", description="", disk_mb=1024, is_public=True
        )
        larger = Plan(**values)
        db.add(larger)
        db.flush()
        snapshot = plans.PlanSnapshot.model_validate(larger)

    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    path = f"{BASE}/orders/upgrade"
    body = {
        "account_id": 1,
        "plan_slug": snapshot.slug,
        "plan_revision": snapshot.signup_revision("test-secret"),
    }
    for advertised_disk_mb in (512, 1024):
        with Session(app.state.db) as db, db.begin():
            db.get_one(Plan, 1).disk_mb = advertised_disk_mb
        (account,) = browser.get(f"{BASE}/upgrade-options").json()["accounts"]
        assert account["provisioned_disk_mb"] == provisioned_disk_mb
        assert account["plans"] == []
        assert browser.post(path, json=body).status_code == 409

    with Session(app.state.db) as db, db.begin():
        assert db.scalars(select(Order)).first() is None
        # This pending order was accepted before the quota check was introduced.
        pending = Order(
            user_id=1,
            plan_id=snapshot.id,
            plan_snapshot=snapshot.model_dump(),
            primary_domain="",
            upgrade_account_id=1,
            confirmed_at=auth.utcnow(),
        )
        db.add(pending)
        db.flush()
        order_id, revision = pending.id, pending.revision

    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    response = admin.post(
        f"/api/admin/orders/{order_id}/approve", json={"revision": revision}
    )
    assert response.status_code == 409
    with Session(app.state.db) as db:
        assert db.get_one(Account, 1).plan_id == 1
        assert db.get_one(Order, order_id).status == "pending"
        assert (
            db.scalars(select(Job).where(Job.kind == "order.upgrade")).first() is None
        )
        assert db.scalars(select(AuditLog)).first() is None
    assert fake_agent.calls == []


def test_replacement_attempts_are_limited_by_client_and_ip_before_writing(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = auth.utcnow()
    monkeypatch.setattr(auth, "utcnow", lambda: now)
    with Session(app.state.db) as db, db.begin():
        db.delete(db.get_one(Account, 1))
        db.get_one(User, 1).email_verified_at = now
        db.get_one(User, 2).email_verified_at = now
        plan = db.get_one(Plan, 1)
        plan.is_public = True
        snapshot = plans.PlanSnapshot.model_validate(plan)
        db.add(Setting(key="signups_open", value=True))
        rejected = Order(
            user_id=1,
            plan_id=plan.id,
            plan_snapshot=snapshot.model_dump(),
            primary_domain="old.example.test",
            status="rejected",
            confirmed_at=now,
        )
        db.add(rejected)
        db.flush()
        rejected_id = rejected.id

    path = f"{BASE}/orders/replacement"
    body = {
        "rejected_order_id": rejected_id,
        "plan_slug": snapshot.slug,
        "plan_revision": snapshot.signup_revision("test-secret"),
        "primary_domain": "new.example.test",
    }
    alice = TestClient(
        app, base_url=ORIGIN, headers=headers(), client=("192.0.2.10", 12345)
    )
    for _ in range(auth.ATTEMPT_LIMIT):
        assert (
            alice.post(
                path, json=body | {"rejected_order_id": rejected_id + 1}
            ).status_code
            == 409
        )

    moved = TestClient(
        app, base_url=ORIGIN, headers=headers(), client=("192.0.2.11", 12345)
    )
    bob = TestClient(
        app, base_url=ORIGIN, headers=headers("bob"), client=("192.0.2.10", 12345)
    )
    statements: list[str] = []

    def record_statement(
        _connection: Connection, _cursor: object, statement: str, *_: object
    ) -> None:
        statements.append(statement)

    event.listen(app.state.db, "before_cursor_execute", record_statement)
    try:
        for browser in (alice, moved, bob):
            limited = browser.post(path, json=body)
            assert limited.status_code == 429
            assert (
                int(limited.headers["Retry-After"]) == auth.RATE_WINDOW.total_seconds()
            )
        assert "BEGIN IMMEDIATE" not in statements
    finally:
        event.remove(app.state.db, "before_cursor_execute", record_statement)

    now += auth.RATE_WINDOW
    assert alice.post(path, json=body).status_code == 201
    with Session(app.state.db) as db:
        assert db.scalars(select(Order.status).order_by(Order.id)).all() == [
            "rejected",
            "pending",
        ]


def test_profile_and_password_require_csrf_and_change_only_the_caller(
    app: FastAPI,
) -> None:
    browser = TestClient(app, base_url=ORIGIN)
    profile = f"{BASE}/profile"
    password = f"{profile}/password"
    body = {"current_password": PASSWORD, "new_password": "replacement password"}
    assert browser.patch(profile, json={"name": "Updated"}).status_code == 401
    assert (
        browser.patch(
            profile, json={"name": "Updated"}, headers={"Cookie": headers()["Cookie"]}
        ).status_code
        == 403
    )
    assert (
        browser.post(
            password, json=body, headers={"Cookie": headers()["Cookie"]}
        ).status_code
        == 403
    )
    assert (
        browser.patch(
            profile, json={"name": "Updated", "user_id": 2}, headers=headers()
        ).status_code
        == 422
    )
    assert (
        browser.post(
            password, json={**body, "user_id": 2}, headers=headers()
        ).status_code
        == 422
    )
    assert (
        browser.patch(profile, json={"name": "  "}, headers=headers()).status_code
        == 422
    )
    updated = browser.patch(profile, json={"name": " Updated "}, headers=headers())
    assert updated.status_code == 200
    assert updated.json()["name"] == "Updated"
    rejected = browser.post(
        password, json={**body, "current_password": "wrong"}, headers=headers()
    )
    assert rejected.status_code == 400
    assert browser.post(password, json=body, headers=headers()).status_code == 204
    assert browser.get(profile, headers=headers()).status_code == 200
    assert browser.get(profile, headers=headers("other")).status_code == 401
    assert browser.get(profile, headers=headers("bob")).json()["user"]["name"] == "Bob"
    assert (
        browser.get(
            profile, headers={**headers("admin"), "Host": "admin.example.test"}
        ).status_code
        == 403
    )
    with Session(app.state.db) as db:
        alice = db.get_one(User, 1)
        assert auth.password_hasher.verify(alice.password_hash, body["new_password"])
        assert db.get_one(User, 2).password_hash == "unused"
        assert db.scalars(select(EmailToken)).one().used_at is not None
        changes = db.scalars(
            select(AuditLog).where(AuditLog.user_id.is_not(None))
        ).all()
        assert {(row.action, row.user_id) for row in changes} == {
            ("client.profile.update", 1),
            ("auth.password_change", 1),
        }


def test_client_provisioning_limits_ssl_progress_and_deletion(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    for domain in ("alice.example.test", "another.example.test", "third.example.test"):
        assign_domain(app, domain)

    async def exercise() -> None:
        site_body = {"account_id": 1, "domain": "alice.example.test"}
        db_body = {"account_id": 1, "name": "alice_data", "db_user": "alice_user"}
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_result({"php": "8.10"})
            fake_agent.queue_result({"docroot": "/fixture"})
            first = await browser.post(f"{BASE}/sites", json=site_body)
            assert first.status_code == 201, first.text
            site_id = first.json()["id"]
            assert first.json()["php_version"] == "8.10"
            fake_agent.queue_result({"docroot": "/fixture"})
            second = await browser.post(
                f"{BASE}/sites", json={**site_body, "domain": "another.example.test"}
            )
            assert second.status_code == 201, second.text
            assert second.json()["php_version"] == "8.10"
            too_many = await browser.post(
                f"{BASE}/sites", json={**site_body, "domain": "third.example.test"}
            )
            assert too_many.status_code == 409
            assert "site limit" in too_many.json()["detail"]
            assert [call["op"] for call in fake_agent.calls] == [
                "site.php_pool",
                "site.create",
                "site.create",
            ]
            assert all(
                call["params"]["graceful_php"] is True for call in fake_agent.calls[1:]
            )

            fake_agent.queue_result(
                {"name": db_body["name"], "db_user": db_body["db_user"]}
            )
            created_db = await browser.post(f"{BASE}/databases", json=db_body)
            assert created_db.status_code == 201, created_db.text
            assert created_db.headers["cache-control"] == "no-store"
            credential = created_db.json()["password"]
            assert credential == fake_agent.calls[-1]["params"]["password"]
            too_many = await browser.post(
                f"{BASE}/databases",
                json={**db_body, "name": "alice_extra", "db_user": "alice_extra"},
            )
            assert too_many.status_code == 409
            assert "database limit" in too_many.json()["detail"]
            database_list = await browser.get(f"{BASE}/databases")
            assert credential not in database_list.text
            database_id = database_list.json()[0]["id"]
            account = (await browser.get(f"{BASE}/accounts")).json()[0]
            assert (account["site_count"], account["database_count"]) == (2, 1)
            assert account["plan"]["slug"] == "starter"

            issue = f"{BASE}/sites/{site_id}/ssl"
            admin_job = await browser.post(
                f"/api/admin/sites/{site_id}/ssl",
                headers={**headers("admin"), "Host": "admin.example.test"},
            )
            assert admin_job.status_code == 202
            job_id = str(admin_job.json()["id"])
            requested = await browser.post(issue)
            assert requested.status_code == 202
            assert (
                requested.json()
                == (await browser.post(issue)).json()
                == {"job_id": job_id}
            )
            job_path = f"{BASE}/jobs/{job_id}"
            assert (await browser.get(job_path)).json()["status"] == "queued"
            listed_site = (await browser.get(f"{BASE}/sites")).json()[0]
            assert listed_site["ssl_job"] == {"id": job_id, "pending": True}
            foreign_sites = await browser.get(f"{BASE}/sites", headers=headers("bob"))
            assert all(site["ssl_job"] is None for site in foreign_sites.json())
            assert (
                await browser.get(job_path, headers=headers("bob"))
            ).status_code == 404

            fake_agent.queue_result(None)
            fake_agent.queue_result({"expires_at": "2099-07-15T00:00:00Z"})
            async with app.router.lifespan_context(app):
                async with asyncio.timeout(5):
                    while (await browser.get(job_path)).json()["status"] in {
                        "queued",
                        "running",
                    }:
                        await asyncio.sleep(0.01)
            assert (await browser.get(job_path)).json()["status"] == "ok"
            cooldown = await browser.post(issue)
            assert cooldown.status_code == 429
            assert 0 < int(cooldown.headers["Retry-After"]) <= 900
            listed_site = (await browser.get(f"{BASE}/sites")).json()[0]
            assert listed_site["certificate_expires_at"] == "2099-07-15T00:00:00Z"
            assert listed_site["ssl_job"] == {"id": job_id, "pending": False}

            second_site_id = second.json()["id"]
            another_job = await browser.post(f"{BASE}/sites/{second_site_id}/ssl")
            assert another_job.status_code == 202
            another_job_id = another_job.json()["job_id"]
            assert (
                await browser.get(f"{BASE}/jobs/{another_job_id}")
            ).status_code == 200

            app.state.license.dev = False
            for path, body in [
                (issue, None),
                (f"{BASE}/sites", site_body),
                (f"{BASE}/databases", db_body),
            ]:
                blocked = await browser.post(path, json=body)
                assert blocked.status_code == 402
                assert blocked.json()["code"] == "license_restricted"
            fake_agent.queue_result({"deleted": True})
            fake_agent.queue_result({"deleted": True})
            assert (await browser.delete(f"{BASE}/sites/{site_id}")).status_code == 204
            assert fake_agent.calls[-1]["params"]["graceful_php"] is True
            assert (
                await browser.delete(f"{BASE}/databases/{database_id}")
            ).status_code == 204
            account = (await browser.get(f"{BASE}/accounts")).json()[0]
            assert (account["site_count"], account["database_count"]) == (1, 0)
        with Session(app.state.db) as db:
            changes = db.scalars(select(AuditLog).where(AuditLog.user_id == 1)).all()
            assert {
                "site.create",
                "site.delete",
                "db.create",
                "db.delete",
                "job.enqueue",
                "ssl.issue_requested",
            } <= {row.action for row in changes}
            assert all(credential not in str(row.details) for row in changes)

    monkeypatch.setattr(jobs, "POLL_INTERVAL", 0.01)
    asyncio.run(exercise())


def test_client_first_site_uses_the_active_php_reported_by_the_agent(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    domain = "alice.example.test"
    assign_domain(app, domain)

    async def exercise() -> None:
        path = f"{BASE}/sites"
        body = {"account_id": 1, "domain": domain}
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_error(
                "conflict", "No supported PHP-FPM service is active."
            )
            refused = await browser.post(path, json=body)
            assert refused.status_code == 409
            assert "active" in refused.json()["detail"]
            assert (await browser.get(f"{BASE}/accounts")).json()[0]["site_count"] == 0
            assert [call["op"] for call in fake_agent.calls] == ["site.php_pool"]

            fake_agent.queue_result({"php": "8.2"})
            fake_agent.queue_result({"docroot": "/fixture"})
            created = await browser.post(path, json=body)
            assert created.status_code == 201, created.text

            app.state.license.dev = False
            fake_agent.queue_result({"deleted": True})
            deleted = await browser.delete(f"{path}/{created.json()['id']}")
            assert deleted.status_code == 204, deleted.text
            assert (await browser.get(f"{BASE}/accounts")).json()[0]["site_count"] == 0

            app.state.license.dev = True
            fake_agent.queue_result({"php": "8.2"})
            fake_agent.queue_result({"docroot": "/fixture"})
            recreated = await browser.post(path, json=body)
            assert recreated.status_code == 201, recreated.text
            assert recreated.json()["php_version"] == "8.2"
            assert recreated.json()["id"] != created.json()["id"]

        assert [call["op"] for call in fake_agent.calls[1:]] == [
            "site.php_pool",
            "site.create",
            "site.delete",
            "site.php_pool",
            "site.create",
        ]
        for call in fake_agent.calls:
            assert call["params"]["user"] == "alice"
            if call["op"] in {"site.create", "site.delete"}:
                assert call["params"]["graceful_php"] is True

    asyncio.run(exercise())


def test_pending_creations_reserve_quota_and_allow_an_identical_retry(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    for domain in ("alice.example.test", "new.example.test"):
        assign_domain(app, domain)
    now = monotonic_ns()
    monkeypatch.setattr(sites, "monotonic_ns", lambda: now)
    monkeypatch.setattr(databases, "monotonic_ns", lambda: now)
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).max_sites = 1

    async def exercise() -> None:
        nonlocal now
        site_path, database_path = f"{BASE}/sites", f"{BASE}/databases"
        site_body = {"account_id": 1, "domain": "alice.example.test"}
        db_body = {"account_id": 1, "name": "alice_prod", "db_user": "alice_prod"}
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_result({"php": "8.3"})
            fake_agent.queue_result({})
            fake_agent.queue_result({})
            assert (await browser.post(site_path, json=site_body)).status_code == 502
            assert (await browser.post(database_path, json=db_body)).status_code == 502
            account = (await browser.get(f"{BASE}/accounts")).json()[0]
            assert (account["site_count"], account["database_count"]) == (1, 1)
            assert (
                await browser.post(
                    site_path, json={**site_body, "domain": "new.example.test"}
                )
            ).status_code == 409
            assert (
                await browser.post(
                    database_path,
                    json={
                        **db_body,
                        "name": "alice_extra",
                        "db_user": "alice_extra",
                    },
                )
            ).status_code == 409
            assert len(fake_agent.calls) == 3

            now += 1000 * 10**9
            fake_agent.queue_result({"docroot": "/fixture"})
            fake_agent.queue_result({"name": "alice_prod", "db_user": "alice_prod"})
            assert (await browser.post(site_path, json=site_body)).status_code == 201
            database_retry = await browser.post(database_path, json=db_body)
            assert database_retry.status_code == 201
            assert (
                fake_agent.calls[3]["params"]["request_id"]
                == fake_agent.calls[1]["params"]["request_id"]
            )
            assert (
                fake_agent.calls[4]["params"]["request_id"]
                == fake_agent.calls[2]["params"]["request_id"]
            )
            assert (
                database_retry.json()["password"]
                == fake_agent.calls[2]["params"]["password"]
            )

    asyncio.run(exercise())


def test_client_site_requires_exact_assignment_before_reserving_domain(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    admin_path = "/api/admin/sites/domain-assignments"
    assignment = {"domain": "co.uk", "account_id": 1, "approved": True}
    assert alice.put(admin_path, json=assignment).status_code == 403
    admin = TestClient(
        app,
        base_url="https://admin.example.test",
        headers={"Cookie": headers("admin")["Cookie"]},
    )
    assert admin.put(admin_path, json=assignment).status_code == 403

    assign_domain(app, "Shop.CO.UK", account_id=2)
    assign_domain(app, "temporary.example.net")
    assign_domain(app, "temporary.example.net", approved=False)
    for domain in ("co.uk", "shop.co.uk", "temporary.example.net"):
        response = alice.post(f"{BASE}/sites", json={"account_id": 1, "domain": domain})
        assert response.status_code == 403, response.text
    assert fake_agent.calls == []
    with Session(app.state.db) as db:
        assert db.scalars(select(Site.domain)).all() == ["bob.example.test"]
        assert db.scalars(select(AuditLog.action).order_by(AuditLog.id)).all() == [
            "site.domain_assign",
            "site.domain_assign",
            "site.domain_revoke",
        ]

    async def create_approved_site() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as bob,
        ):
            fake_agent.queue_result({"docroot": "/fixture"})
            response = await bob.post(
                f"{BASE}/sites", json={"account_id": 2, "domain": "SHOP.co.uk"}
            )
            assert response.status_code == 201, response.text
            assert response.json()["domain"] == "shop.co.uk"

    asyncio.run(create_approved_site())


def test_ssl_limits_are_atomic_and_follow_the_tenant_across_accounts(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Account(id=3, owner_user_id=1, plan_id=1, username="aliceother"))
        db.flush()
        db.add_all(
            [
                Site(id=3, account_id=1, domain="alice.example.com", php_version="8.3"),
                Site(id=4, account_id=3, domain="alice.example.net", php_version="8.3"),
            ]
        )

    def path(site_id: int) -> str:
        return f"{BASE}/sites/{site_id}/ssl"

    async def request_concurrently() -> tuple[int, int]:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
        ) as alice:
            responses = await asyncio.gather(alice.post(path(3)), alice.post(path(4)))
        assert sorted(response.status_code for response in responses) == [202, 429]
        winner, accepted = next(
            (site_id, response)
            for site_id, response in zip((3, 4), responses, strict=True)
            if response.status_code == 202
        )
        return winner, int(accepted.json()["job_id"])

    winner, job_id = asyncio.run(request_concurrently())
    other = 7 - winner
    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    bob = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    assert alice.post(path(winner)).json() == {"job_id": str(job_id)}
    assert bob.post(path(2)).status_code == 202

    now = datetime.now(UTC).replace(tzinfo=None)
    with Session(app.state.db) as db, db.begin():
        job = db.get_one(Job, job_id)
        job.status = "failed"
        job.created_at = now - timedelta(hours=1)
        job.finished_at = now
        job.account_id = None  # Account deletion clears the job's account FK.
    for site_id in (winner, other):
        denied = alice.post(path(site_id))
        assert denied.status_code == 429
        assert 0 < int(denied.headers["Retry-After"]) <= 900
    assert admin.post(f"/api/admin/sites/{winner}/ssl").status_code == 202

    def clear_cooldown(completed_id: int, offset: int) -> None:
        with Session(app.state.db) as db, db.begin():
            job = db.get_one(Job, completed_id)
            job.status = "ok"
            job.created_at = job.finished_at = now - timedelta(hours=offset)

    for offset in range(1, ssl.CLIENT_ISSUE_LIMIT):
        clear_cooldown(job_id, offset)
        accepted = alice.post(path(other))
        assert accepted.status_code == 202, accepted.text
        job_id = int(accepted.json()["job_id"])
    clear_cooldown(job_id, ssl.CLIENT_ISSUE_LIMIT)
    budget = alice.post(path(other))
    assert budget.status_code == 429
    assert int(budget.headers["Retry-After"]) > 900
    with Session(app.state.db) as db, db.begin():
        db.get_one(Job, job_id).created_at = now - ssl.CLIENT_ISSUE_WINDOW
    assert alice.post(path(other)).status_code == 202
    assert fake_agent.calls == []


@pytest.mark.parametrize("resource", ["sites", "databases"])
def test_client_create_and_delete_share_burst_and_hourly_budgets(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch, resource: str
) -> None:
    now = 10000.0
    monkeypatch.setattr(client_budgets, "time", lambda: now)
    assign_domain(app, "new.example.net")
    assign_domain(app, "bob-new.example.net", account_id=2)
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).max_databases = 2
        db.add_all(
            [
                Site(id=1, account_id=1, domain="held.example.net", php_version="8.3"),
                Database(id=1, account_id=1, name="alice_held", db_user="alice_held"),
            ]
        )

    path = f"{BASE}/{resource}"
    listing = Site if resource == "sites" else Database

    def new_resource(
        owner: str, account_id: int
    ) -> tuple[dict[str, object], dict[str, str]]:
        if resource == "sites":
            domain = "new.example.net" if account_id == 1 else "bob-new.example.net"
            return {"account_id": account_id, "domain": domain}, {"docroot": "/fixture"}
        params = {"name": f"{owner}_new", "db_user": f"{owner}_new"}
        return {"account_id": account_id, **params}, params

    async def exercise() -> None:
        nonlocal now
        body, result = new_resource("alice", 1)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):

            async def create_and_delete(owner: str, account_id: int) -> None:
                body, result = new_resource(owner, account_id)
                fake_agent.queue_result(result)
                created = await browser.post(path, json=body, headers=headers(owner))
                assert created.status_code == 201, created.text
                rows = (await browser.get(path, headers=headers(owner))).json()
                created_id = max(row["id"] for row in rows)
                fake_agent.queue_result({"deleted": True})
                deleted = await browser.delete(
                    f"{path}/{created_id}", headers=headers(owner)
                )
                assert deleted.status_code == 204, deleted.text

            for batch in range(3):
                for _ in range(2):
                    await create_and_delete("alice", 1)
                if batch == 0:
                    calls = len(fake_agent.calls)
                    for response in (
                        await browser.post(path, json=body),
                        await browser.delete(f"{path}/1"),
                    ):
                        assert response.status_code == 429, response.text
                        assert int(response.headers["Retry-After"]) == 60
                    assert len(fake_agent.calls) == calls
                if batch < 2:
                    now += 61

            calls = len(fake_agent.calls)
            for offset in (0, 61):
                now += offset
                for response in (
                    await browser.post(path, json=body),
                    await browser.delete(f"{path}/1"),
                ):
                    assert response.status_code == 429, response.text
                    assert 3000 < int(response.headers["Retry-After"]) <= 3600
                assert len(fake_agent.calls) == calls

            with Session(app.state.db) as db:
                assert db.get_one(listing, 1).pending_operation is None
            if resource == "sites":
                with Session(app.state.db) as db, db.begin():
                    db.delete(db.get_one(Site, 1))
                denied = await browser.post(path, json=body)
                assert denied.status_code == 429
                assert len(fake_agent.calls) == calls  # PHP discovery was skipped.

            await create_and_delete("bob", 2)
            admin_body = {**body, "php_version": "8.3"} if resource == "sites" else body
            fake_agent.queue_result(result)
            admin = await browser.post(
                f"/api/admin/{resource}",
                json=admin_body,
                headers={**headers("admin"), "Host": "admin.example.test"},
            )
            assert admin.status_code == 201, admin.text

    asyncio.run(exercise())


def test_client_php_change_budget_is_per_account_and_admin_is_exempt(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 10000.0
    monkeypatch.setattr(client_budgets, "time", lambda: now)
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.net", php_version="8.3"))

    async def exercise() -> None:
        nonlocal now
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            path = f"{BASE}/sites/1/php"
            for batch in range(2):
                for php in ("8.4", "8.3"):
                    fake_agent.queue_result({"php": php})
                    response = await browser.patch(path, json={"php_version": php})
                    assert response.status_code == 200, response.text
                    assert response.json()["php_version"] == php
                    assert fake_agent.calls[-1]["params"]["graceful_php"] is True
                rejected = await browser.patch(path, json={"php_version": "8.4"})
                assert rejected.status_code == 429
                assert int(rejected.headers["Retry-After"]) == (
                    60 if batch == 0 else 3539
                )
                assert len(fake_agent.calls) == 2 * (batch + 1)
                now += 61
            hourly = await browser.patch(path, json={"php_version": "8.4"})
            assert hourly.status_code == 429
            assert int(hourly.headers["Retry-After"]) > 60
            assert len(fake_agent.calls) == 4

            fake_agent.queue_result({"php": "8.4"})
            bob = await browser.patch(
                f"{BASE}/sites/2/php",
                json={"php_version": "8.4"},
                headers=headers("bob"),
            )
            assert bob.status_code == 200, bob.text
            fake_agent.queue_result({"php": "8.4"})
            admin = await browser.patch(
                "/api/admin/sites/1/php",
                json={"php_version": "8.4"},
                headers={**headers("admin"), "Host": "admin.example.test"},
            )
            assert admin.status_code == 200, admin.text
            assert "graceful_php" not in fake_agent.calls[-1]["params"]

    asyncio.run(exercise())
