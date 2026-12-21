import asyncio
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import monotonic, monotonic_ns, sleep

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient, Response
from pydantic import JsonValue
from sqlalchemy import event, insert, select
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentCommandFailedError
from lpanel.config import Settings
from lpanel.db import migrate
from lpanel.main import create_app
from lpanel.models import (
    Account,
    AuditLog,
    ClientOperationBudget,
    Database,
    EmailToken,
    Job,
    Order,
    OutboxEmail,
    Plan,
    Setting,
    Site,
    User,
    WordPressUpdateRule,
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
    domain_connection,
    hosted_config,
    jobs,
    phpmyadmin,
    plans,
    sites,
    ssl,
    wordpress,
)
from lpanel.services.system import _rebuild_chunks, rebuild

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
        admin_email="operator@example.test",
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


@pytest.mark.parametrize(
    ("endpoint", "user_header"),
    [
        (BASE + "/phpmyadmin/auth", "X-Lpanel-Pma-User"),
        (BASE + "/phpmyadmin-auth", "X-Lpanel-Client"),
        ("/api/internal/phpmyadmin/session", "X-Lpanel-Pma-User"),
    ],
)
def test_phpmyadmin_auth_uses_the_authenticated_user_across_sessions(
    app: FastAPI,
    endpoint: str,
    user_header: str,
) -> None:
    internal = endpoint.startswith("/api/internal/")
    with TestClient(app, base_url=ORIGIN) as browser:
        denied = browser.get(endpoint, headers={user_header: "2"})
        assert denied.status_code == 401
        assert user_header not in denied.headers
        for session, user in [("alice", "1"), ("other", "1"), ("bob", "2")]:
            response = browser.get(
                endpoint, headers={**headers(session), user_header: "99"}
            )
            assert response.status_code == 204
            assert response.headers[user_header] == user
            if internal:
                token_hash = auth.token_hash(session)
                assert response.headers["X-Lpanel-Pma-Session"] == auth.token_hash(
                    f"phpmyadmin:{token_hash}"
                )
    with TestClient(app, base_url="https://admin.example.test") as browser:
        response = browser.get(endpoint, headers=headers("admin"))
        assert response.status_code == 403
        assert user_header not in response.headers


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
        ("disable_app", "installations of this app are disabled"),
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
        elif change == "disable_app":
            db.add(
                Setting(
                    key="quick_app.joomla",
                    value={"enabled": False, "default_version": None},
                )
            )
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
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).max_db_user_connections = 7

    async def agent_call(op, params, *, stdin, on_progress):
        assert op == "appinstall.run"
        assert stdin == password and password not in str(params)
        assert params["admin_email"] == "admin@example.test"
        assert params["site_id"] == {"user": "alice", "domain": "alice.example.test"}
        assert params["db_name"] == db_name
        assert params["max_user_connections"] == 7
        await on_progress(1, "download")
        await on_progress(2, f"{password} {db_name} /etc/lpanel/secrets.env")
        await on_progress(3, "create_database")
        progress = browser.get(BASE + f"/jobs/{job_id}")
        assert progress.json()["result"] == {"phase": "create_database", "step": 3}
        assert password not in progress.text
        assert db_name not in progress.text
        assert "/etc/lpanel" not in progress.text
        assert [event["message"] for event in progress.json()["install_steps"]] == [
            "Preparing the installation",
            "Downloading and verifying the release",
            "Creating the database",
        ]
        assert progress.json()["install_target"]["domain"] == "alice.example.test"
        denied = browser.get(BASE + f"/jobs/{job_id}", headers=headers("bob"))
        assert denied.status_code == 404
        assert "install_steps" not in denied.json()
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
    assert db_name not in final.text
    steps = final.json()["install_steps"]
    assert [event["phase"] for event in steps] == [
        "prepare",
        "download",
        "create_database",
        *(["rollback", "rollback_complete"] if fails else []),
    ]
    assert all(set(event) == {"at", "phase", "message"} for event in steps)
    assert final.headers["cache-control"] == "no-store"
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


def test_app_install_step_history_keeps_only_recent_events(app: FastAPI) -> None:
    with Session(app.state.db) as db, db.begin():
        job = jobs.enqueue(db, appinstall.INSTALL, {})
        job_id = job.id
    claimed = jobs.claim_next_job(app.state.db)
    assert claimed is not None and claimed.id == job_id
    appinstall._progress(app.state.db, job_id, "prepare")
    for step in range(1, appinstall.MAX_STEP_EVENTS + 1):
        appinstall._progress(app.state.db, job_id, "run", step)
    jobs.finish_job(app.state.db, job_id, jobs.JobOutcome())
    with Session(app.state.db) as db:
        events = appinstall.step_events(db.get_one(Job, job_id))
    assert len(events) == appinstall.MAX_STEP_EVENTS
    assert all(event.phase == "run" for event in events)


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
        ("GET", "/sites/2/domain-connection", None),
        ("POST", "/sites/2/appinstall", {"app": "laravel", "version": "^12.0"}),
        ("POST", "/sites/2/copy", {"mode": "clone", "destination_site_id": 1}),
        (
            "POST",
            "/orders/upgrade",
            {"account_id": 2, "plan_slug": "starter", "plan_revision": "a" * 64},
        ),
        ("POST", "/accounts/2/database-quota/refresh", None),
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


@pytest.mark.parametrize("restricted", [False, True])
def test_site_copy_hides_foreign_destination_and_databases(
    app: FastAPI, fake_agent: FakeAgent, restricted: bool
) -> None:
    app.state.license.dev = not restricted
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            [
                Site(
                    id=1, account_id=1, domain="alice.example.test", php_version="8.3"
                ),
                Site(id=3, account_id=1, domain="copy.example.test", php_version="8.3"),
            ]
        )
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    for params, selector in [
        ({"mode": "clone"}, "destination_site_id"),
        ({"mode": "clone", "destination_site_id": 3}, "database_ids"),
        (
            {"mode": "staging", "staging_password": "private staging password"},
            "database_ids",
        ),
    ]:
        foreign, missing = (
            browser.post(
                f"{BASE}/sites/1/copy",
                json={**params, selector: [id] if selector == "database_ids" else id},
            )
            for id in (2, 99)
        )
        assert foreign.status_code == missing.status_code == 404
        assert foreign.json() == missing.json()
    assert fake_agent.calls == []
    with Session(app.state.db) as db:
        assert db.scalar(select(Job.id).where(Job.kind == "site.copy")) is None
        assert db.scalar(select(AuditLog.id)) is None


def test_domain_connection_checks_the_owned_domain_and_expected_address(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.get_one(Account, 1).dedicated_ip = "192.0.2.8"
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))

    answers = ["192.0.2.8"]

    async def resolve(owner: int, domain: str, port: int) -> list[str]:
        assert (owner, domain, port) == (1, "alice.example.test", 443)
        return answers

    monkeypatch.setattr(domain_connection.resolver, "resolve", resolve)
    client = TestClient(app, base_url=ORIGIN, headers=headers())
    path = f"{BASE}/sites/1/domain-connection"
    assert client.get(path).json() == {"address": "192.0.2.8", "status": "connected"}
    answers.append("192.0.2.9")
    assert client.get(path).json() == {"address": "192.0.2.8", "status": "waiting"}
    assert client.get(path, headers=headers("bob")).status_code == 404
    assert fake_agent.calls == []


def test_upgrade_order_is_unique_and_applies_only_to_its_existing_account(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.get_one(User, 1).email_verified_at = auth.utcnow()
        starter = plans.PlanSnapshot.model_validate(db.get_one(Plan, 1))
        for slug, overrides in (
            (
                "plus",
                {"max_sites": 4, "max_databases": 3, "max_db_user_connections": 24},
            ),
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
    fake_agent.queue_result({"user": "alice", "max_user_connections": 24})

    async def approve_upgrade() -> Response:
        async with fake_agent.serve():
            return await asyncio.to_thread(
                admin.post,
                f"/api/admin/orders/{new_review['id']}/approve",
                json={"revision": new_review["revision"]},
            )

    approved = asyncio.run(approve_upgrade())
    assert approved.status_code == 202, approved.text
    job_path = f"{BASE}/jobs/{approved.json()['job_id']}"
    assert browser.get(job_path).json()["status"] == "ok"
    assert browser.get(job_path, headers=headers("bob")).status_code == 404
    with Session(app.state.db) as db:
        assert db.get_one(Order, new_review["id"]).status == "provisioned"
        assert db.get_one(Account, 1).plan_id == new_review["plan_id"]
        assert db.get_one(Account, 2).plan_id == 1
        assert db.scalars(
            select(AuditLog.action)
            .where(AuditLog.target == f"order:{new_review['id']}")
            .order_by(AuditLog.id)
        ).all() == ["order.upgrade_requested", "order.upgrade_approve"]
    assert (
        browser.get(f"{BASE}/upgrade-options").json()["accounts"][0]["pending_order_id"]
        is None
    )
    (call,) = fake_agent.calls
    params = call["params"].copy()
    assert isinstance(params.pop("dispatch_deadline_ns"), int)
    assert (call["op"], params) == (
        "db.set_connection_limit",
        {"user": "alice", "max_user_connections": 24},
    )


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


@pytest.mark.parametrize("disk_mb", [0, 1, 2**32 - 1, 2**32])
def test_replacement_plan_must_have_a_provisionable_disk_quota(
    app: FastAPI, disk_mb: int
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.delete(db.get_one(Account, 1))
        now = auth.utcnow()
        db.get_one(User, 1).email_verified_at = now
        plan = db.get_one(Plan, 1)
        plan.is_public = True
        plan.disk_mb = disk_mb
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

    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    offered = alice.get(f"{BASE}/upgrade-options").json()["replacement"]["plans"]
    eligible = 1 <= disk_mb <= 2**32 - 1
    assert [plan["slug"] for plan in offered] == ([snapshot.slug] if eligible else [])
    result = alice.post(
        f"{BASE}/orders/replacement",
        json={
            "rejected_order_id": rejected_id,
            "plan_slug": snapshot.slug,
            "plan_revision": snapshot.signup_revision("test-secret"),
            "primary_domain": "new.example.test",
        },
    )
    assert result.status_code == (201 if eligible else 409)
    if not eligible:
        assert "disk quota" in result.json()["detail"]
        with Session(app.state.db) as db:
            assert db.scalars(select(Order.status)).all() == ["rejected"]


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
    for new_password in ("a" * 11, "a" * 129):
        assert (
            browser.post(
                password, json={**body, "new_password": new_password}, headers=headers()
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


@pytest.mark.parametrize("analyze", [False, True], ids=["fresh", "analyzed"])
def test_client_site_list_bounds_pending_ssl_lookup_with_completed_history(
    app: FastAPI, analyze: bool
) -> None:
    domains = {site_id: f"site-{site_id}.example.test" for site_id in range(10, 30)}
    target = {"site_id": 10, "account_id": 1, "domain": domains[10]}
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            Site(id=site_id, account_id=1, domain=domain, php_version="8.3")
            for site_id, domain in domains.items()
        )
        db.add_all(
            [
                Job(kind=ssl.ISSUE, params=target, status="running"),
                Job(
                    kind=ssl.ISSUE,
                    params={"site_id": 11, "domain": domains[11]},
                    status="queued",
                    account_id=1,
                ),
                Job(
                    kind=ssl.ISSUE,
                    params={"site_id": 12, "account_id": 1},
                    status="queued",
                ),
                Job(
                    kind=ssl.ISSUE,
                    params={"site_id": 13, "account_id": 2, "domain": domains[13]},
                    status="queued",
                ),
                Job(
                    kind=ssl.ISSUE,
                    params=target | {"site_id": 14},
                    status="queued",
                ),
            ]
        )
        completed_target = target | {"site_id": 15, "domain": domains[15]}
        db.execute(
            insert(Job),
            [{"kind": ssl.ISSUE, "params": completed_target, "status": "ok"}] * 10_000,
        )
        owned_target = target | {"site_id": 11, "domain": domains[11]}
        db.execute(
            insert(Job),
            [
                {
                    "kind": ssl.ISSUE,
                    "account_id": 1,
                    "params": owned_target,
                    "status": "ok",
                }
            ]
            * 10_000,
        )
        if analyze:
            db.connection().exec_driver_sql("ANALYZE")

    progress_calls = 0
    site_queries: list[tuple[str, tuple[object, ...]]] = []

    def count_progress() -> int:
        nonlocal progress_calls
        progress_calls += 1
        return 0

    def count_sqlite_steps(connection: sqlite3.Connection, _: object) -> None:
        connection.set_progress_handler(count_progress, 1_000)

    def capture_site_query(
        _connection: Connection,
        _cursor: object,
        statement: str,
        parameters: tuple[object, ...],
        *_: object,
    ) -> None:
        if statement.startswith("SELECT sites."):
            site_queries.append((statement, parameters))

    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    event.listen(app.state.db, "connect", count_sqlite_steps)
    event.listen(app.state.db, "before_cursor_execute", capture_site_query)
    try:
        response = browser.get(f"{BASE}/sites")
    finally:
        event.remove(app.state.db, "before_cursor_execute", capture_site_query)
        event.remove(app.state.db, "connect", count_sqlite_steps)

    assert response.status_code == 200, response.text
    listed = response.json()
    assert [site["id"] for site in listed] == list(domains)
    assert [site["id"] for site in listed if site["ssl_issue_pending"]] == [10, 11]
    assert listed[0]["ssl_job"] is None
    assert listed[1]["ssl_job"]["pending"] is True
    [(statement, parameters)] = site_queries
    with app.state.db.connect() as connection:
        plan = [
            detail
            for _, _, _, detail in connection.exec_driver_sql(
                "EXPLAIN QUERY PLAN " + statement, parameters
            )
        ]
    job_searches = [step for step in plan if step.startswith("SEARCH jobs ")]
    assert any(
        "INDEX ix_jobs_ssl_site_latest (account_id=? AND ssl_site_id=? AND ssl_domain=?)"
        in step
        for step in job_searches
    ), plan
    assert any(
        "INDEX ix_jobs_ssl_pending (kind=? AND status=?)" in step
        for step in job_searches
    ), plan
    # Even one scan of the completed jobs would exceed this instruction budget.
    assert progress_calls < 10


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
            job_path = f"{BASE}/jobs/{job_id}"
            listed_site = (await browser.get(f"{BASE}/sites")).json()[0]
            assert (
                listed_site["ssl_issue_pending"] is listed_site["ssl_pending"] is True
            )
            assert listed_site["ssl_job"] is None
            assert (await browser.get(job_path)).status_code == 404

            requested = await browser.post(issue)
            assert requested.status_code == 202
            assert (
                requested.json()
                == (await browser.post(issue)).json()
                == {"job_id": job_id}
            )
            assert (await browser.get(job_path)).json()["status"] == "queued"
            listed_site = (await browser.get(f"{BASE}/sites")).json()[0]
            assert listed_site["ssl_issue_pending"] is True
            assert listed_site["ssl_job"] == {"id": job_id, "pending": True}
            foreign_sites = await browser.get(f"{BASE}/sites", headers=headers("bob"))
            assert all(
                site["ssl_job"] is None and site["ssl_issue_pending"] is False
                for site in foreign_sites.json()
            )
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
            assert listed_site["ssl_issue_pending"] is False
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
            assert (await browser.get(site_path)).json()[0][
                "pending_action"
            ] == "create"
            assert (await browser.get(database_path)).json()[0][
                "pending_action"
            ] == "create"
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


@pytest.mark.parametrize("confirmed", [False, True])
def test_revoked_site_assignment_only_allows_confirming_an_existing_receipt(
    app: FastAPI,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    confirmed: bool,
) -> None:
    domain = "assigned.example.test"
    assign_domain(app, domain)
    now = monotonic_ns()
    monkeypatch.setattr(sites, "monotonic_ns", lambda: now)
    path = f"{BASE}/sites"
    body = {"account_id": 1, "domain": domain}

    async def exercise() -> None:
        nonlocal now
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_result({"php": "8.3"})
            fake_agent.queue_response(b"")
            assert (await browser.post(path, json=body)).status_code == 503
            request_id = fake_agent.calls[-1]["params"]["request_id"]
            assign_domain(app, domain, approved=False)
            assert (await browser.post(path, json=body)).status_code == 409
            now += 1000 * 10**9
            observed = {"request_id": request_id, "php": "8.3", "aliases": []}
            fake_agent.queue_result({"site": observed if confirmed else None})
            reply = await browser.post(path, json=body)
            assert reply.status_code == (201 if confirmed else 403), reply.text
            assert (await browser.get(path)).json()[0]["pending_action"] == (
                None if confirmed else "create"
            )

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "site.php_pool",
        "site.create",
        "site.inspect",
    ]


@pytest.mark.parametrize("revoked", [False, True])
@pytest.mark.parametrize(
    "receipt", ["matching", "missing", "wrong_request_id", "wrong_php"]
)
def test_restricted_license_allows_only_verified_site_receipt_recovery(
    app: FastAPI,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    revoked: bool,
    receipt: str,
) -> None:
    domain = "assigned.example.test"
    fresh_domain = "fresh.example.test"
    assign_domain(app, domain)
    assign_domain(app, fresh_domain)
    now = monotonic_ns()
    monkeypatch.setattr(sites, "monotonic_ns", lambda: now)
    path = f"{BASE}/sites"
    body = {"account_id": 1, "domain": domain}

    async def exercise() -> None:
        nonlocal now
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_result({"php": "8.3"})
            fake_agent.queue_response(b"")
            assert (await browser.post(path, json=body)).status_code == 503
            request_id = fake_agent.calls[-1]["params"]["request_id"]
            site_id = (await browser.get(path)).json()[0]["id"]
            if revoked:
                assign_domain(app, domain, approved=False)
            app.state.license.dev = False
            assert (
                await browser.post(path, json=body, headers=headers("bob"))
            ).status_code == 404
            fresh = await browser.post(path, json={**body, "domain": fresh_domain})
            assert fresh.status_code == 402
            assert fresh.json()["code"] == "license_restricted"
            assert (await browser.post(path, json=body)).status_code == 409
            assert [call["op"] for call in fake_agent.calls] == [
                "site.php_pool",
                "site.create",
            ]

            now += 1000 * 10**9
            observed = {"request_id": request_id, "php": "8.3", "aliases": []}
            if receipt == "wrong_request_id":
                observed["request_id"] = "0" * 32
            if receipt == "wrong_php":
                observed["php"] = "8.2"
            fake_agent.queue_result(
                {"site": None if receipt == "missing" else observed}
            )
            reply = await browser.post(path, json=body)
            assert [call["op"] for call in fake_agent.calls[2:]] == ["site.inspect"]
            assert fake_agent.calls[2]["params"] == {"user": "alice", "domain": domain}

            if receipt == "matching":
                assert reply.status_code == 201, reply.text
                assert reply.json()["id"] == site_id
                assert reply.json()["pending_action"] is None
                fake_agent.queue_result({"deleted": True})
                assert (await browser.delete(f"{path}/{site_id}")).status_code == 204
                assert fake_agent.calls[-1]["op"] == "site.delete"
                assert (await browser.get(path)).json() == []
            else:
                assert reply.status_code == (402 if receipt == "missing" else 409)
                if receipt == "missing":
                    assert reply.json()["code"] == "license_restricted"
                listed = (await browser.get(path)).json()
                assert [(site["id"], site["pending_action"]) for site in listed] == [
                    (site_id, "create")
                ]

        with Session(app.state.db) as db:
            records = db.scalars(
                select(AuditLog).where(AuditLog.user_id == 1).order_by(AuditLog.id)
            ).all()
            actions = ["site.create_requested", "site.inspect_requested"]
            if receipt == "matching":
                actions += ["site.create", "site.delete_requested", "site.delete"]
                assert records[2].details == {"domain": domain, "receipt_only": True}
            assert [row.action for row in records] == actions

    asyncio.run(exercise())


def test_client_database_password_reset_rejects_foreign_owners(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    path = f"{BASE}/databases/2/reset-password"

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as browser,
        ):
            assert (await browser.post(path, headers=headers())).status_code == 404
            assert (
                await browser.post(path, headers={"Cookie": headers("bob")["Cookie"]})
            ).status_code == 403
            assert not fake_agent.calls
            fake_agent.queue_result({"name": "bob_prod", "db_user": "bob_prod"})
            reset = await browser.post(path, headers=headers("bob"))
            assert reset.status_code == 200, reset.text
            assert reset.headers["Cache-Control"] == "no-store"
            password = reset.json()["password"]
            assert password == fake_agent.calls[-1]["params"]["password"]
            assert (
                password
                not in (
                    await browser.get(f"{BASE}/databases", headers=headers("bob"))
                ).text
            )

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        assert (
            db.scalar(
                select(AuditLog.user_id).where(AuditLog.action == "db.set_password")
            )
            == 2
        )


def test_client_database_password_reset_round_trips_adjacent_wide_ids(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    first_id = 2**53
    second_id = first_id + 1
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            Database(
                id=database_id,
                account_id=1,
                name=name,
                db_user=name,
                password_reset_required=True,
            )
            for database_id, name in [
                (first_id - 1, "alice_safe"),
                (first_id, "alice_first"),
                (second_id, "alice_second"),
            ]
        )

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            path = f"{BASE}/databases"
            listing = await browser.get(path)
            assert listing.status_code == 200, listing.text
            safe, first, second = listing.json()
            assert safe["id"] == first_id - 1
            assert "id_exact" not in safe
            assert (first["id"], second["id"]) == (first_id, second_id)
            assert (first["id_exact"], second["id_exact"]) == (
                str(first_id),
                str(second_id),
            )

            fake_agent.queue_result({"name": "alice_second", "db_user": "alice_second"})
            reset = await browser.post(f"{path}/{second['id_exact']}/reset-password")
            assert reset.status_code == 200, reset.text
            (call,) = fake_agent.calls
            assert call["op"] == "db.set_password"
            assert call["params"]["name"] == call["params"]["db_user"] == "alice_second"
            assert reset.json()["password"] == call["params"]["password"]

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        assert db.get_one(Database, first_id).password_reset_required
        assert not db.get_one(Database, second_id).password_reset_required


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
            issued = await browser.post(
                "/api/admin/sites/1/ssl",
                headers={**headers("admin"), "Host": "admin.example.test"},
            )
            assert issued.status_code == 202
            for batch in range(2):
                for php in ("8.4", "8.3"):
                    fake_agent.queue_result({"php": php})
                    response = await browser.patch(path, json={"php_version": php})
                    assert response.status_code == 200, response.text
                    site = response.json()
                    assert site["php_version"] == php
                    assert site["ssl_issue_pending"] is site["ssl_pending"] is True
                    assert site["ssl_job"] is None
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


def test_database_quota_is_scoped_and_alerts_once_per_crossing(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    client_path = f"{BASE}/accounts/1/database-quota/refresh"
    admin = "https://admin.example.test"
    admin_path = f"{admin}/api/admin/accounts/1/database-quota/refresh"
    summary = f"{admin}/api/admin/accounts/disk-quota-summary"
    mib = 2**20
    over = {
        "database_bytes": 20 * mib,
        "database_complete": True,
        "file_bytes": 500 * mib,
    }

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            no_csrf = await client.post(
                client_path, headers={"Cookie": headers()["Cookie"]}
            )
            assert no_csrf.status_code == 403
            wrong_host = await client.post(
                "/api/admin/accounts/1/database-quota/refresh", headers=headers("admin")
            )
            assert wrong_host.status_code == 403
            assert (await client.get(summary, headers=headers())).status_code == 401
            forbidden = await client.post(client_path, headers=headers("bob"))
            assert forbidden.status_code == 404
            assert fake_agent.calls == []

            fake_agent.queue_result(over)
            checked = await client.post(client_path, headers=headers())
            assert checked.status_code == 200, checked.text
            quota = checked.json()
            assert quota["status"] == "over_quota"
            assert quota["database_bytes"] == 20 * mib
            assert quota["file_bytes"] == 500 * mib
            assert quota["disk_mb"] == 512
            assert quota["last_verified_at"] == quota["checked_at"]
            accounts = (await client.get(f"{BASE}/accounts", headers=headers())).json()
            assert len(accounts) == 1
            assert accounts[0]["database_quota"] == quota
            assert accounts[0]["disk_used_mb"] == 520
            bob = (await client.get(f"{BASE}/accounts", headers=headers("bob"))).json()
            assert bob[0]["database_quota"] is None
            assert (
                await client.post(client_path, headers=headers())
            ).status_code == 429

            listing = await client.get(
                f"{admin}/api/admin/accounts", headers=headers("admin")
            )
            assert listing.json()[0]["database_quota"] == quota
            assert (await client.get(summary, headers=headers("admin"))).json() == {
                "over_quota_accounts": 1
            }

            async def refresh_admin(reading: dict[str, object]) -> dict[str, object]:
                fake_agent.queue_result(reading)
                response = await client.post(admin_path, headers=headers("admin"))
                assert response.status_code == 200, response.text
                result: dict[str, object] = response.json()
                return result

            still_over = await refresh_admin(over)
            assert still_over["status"] == "over_quota"
            incomplete = await refresh_admin(
                {"database_bytes": mib, "database_complete": False, "file_bytes": None}
            )
            assert incomplete["status"] == "over_quota"
            assert incomplete["last_verified_at"] == still_over["last_verified_at"]
            with Session(app.state.db) as db, db.begin():
                db.get_one(Plan, 1).disk_mb = 520
            recovered = await refresh_admin(over)
            assert recovered["disk_mb"] == 520
            assert recovered["status"] == "within_quota"
            assert (await client.get(summary, headers=headers("admin"))).json() == {
                "over_quota_accounts": 0
            }
            assert (await refresh_admin(over))["status"] == "within_quota"

            # A partial subtotal can prove an overage but cannot prove recovery.
            crossed_again = await refresh_admin(
                {
                    "database_bytes": 521 * mib,
                    "database_complete": False,
                    "file_bytes": None,
                }
            )
            assert crossed_again["status"] == "over_quota"

    asyncio.run(exercise())
    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("db.quota_refresh", {"user": "alice"}),
    ] * 6
    with Session(app.state.db) as db:
        entries = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "db.quota_status")
            .order_by(AuditLog.id)
        ).all()
        assert [(entry.user_id, entry.details) for entry in entries] == [
            (1, {"status": "over_quota"}),
            (3, {"status": "within_quota"}),
            (3, {"status": "over_quota"}),
        ]
        notices = db.scalars(select(OutboxEmail).order_by(OutboxEmail.id)).all()
        assert [(item.template, item.to, item.context) for item in notices] == [
            (
                "disk_quota_exceeded",
                "operator@example.test",
                {"username": "alice", "disk_mb": 512},
            ),
            (
                "disk_quota_recovered",
                "operator@example.test",
                {"username": "alice", "disk_mb": 520},
            ),
            (
                "disk_quota_exceeded",
                "operator@example.test",
                {"username": "alice", "disk_mb": 520},
            ),
        ]


def test_quick_app_login_hides_other_sites_and_returns_uncached_site_links(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    calls: list[dict[str, JsonValue]] = []
    selection = {"installation_id": "12" * 16}

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        assert params["site_id"] == {"user": "alice", "domain": "alice.example.test"}
        if op == "appinstall.list":
            return [
                {"app": "wordpress", "path": "/blog", "version": "7.0", **selection}
            ]
        assert op == "appinstall.login"
        calls.append(params)
        if params.get("installation_id") == selection["installation_id"]:
            return {
                "app": "wordpress",
                "path": "/blog",
                "https": True,
                "token": f"{len(calls):032x}",
            }
        if params["path"] == "/docs":
            return {"app": "joomla", "https": True}
        return {"app": "laravel", "https": True, "login_path": "/login"}

    monkeypatch.setattr(AgentClient, "call", call)
    client = TestClient(app, base_url=ORIGIN)
    own = f"{BASE}/sites/1/apps"
    other = f"{BASE}/sites/2/apps"
    assert client.get(other, headers=headers()).status_code == 404
    assert (
        client.post(f"{other}/login", headers=headers(), json={"path": "/"}).status_code
        == 404
    )
    assert (
        client.post(
            f"{other}/update", headers=headers(), json={"path": "/"}
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"{own}/login",
            headers={"Cookie": headers()["Cookie"]},
            json=selection,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{own}/login", headers=headers(), json={"path": "/../blog"}
        ).status_code
        == 422
    )
    assert client.get(own, headers=headers()).json() == [
        {"app": "wordpress", "path": "/blog", "version": "7.0", **selection}
    ]
    for number in (1, 2):
        reply = client.post(f"{own}/login", headers=headers(), json=selection)
        assert reply.status_code == 200
        assert reply.headers["cache-control"] == "no-store"
        assert reply.json() == {
            "url": f"https://alice.example.test/blog/wp-login.php?lpanel_login=1#{number:032x}"
        }
    for path, suffix in [("/docs", "/docs/administrator/"), ("/", "/login")]:
        reply = client.post(f"{own}/login", headers=headers(), json={"path": path})
        assert reply.json() == {"url": f"https://alice.example.test{suffix}"}
    with Session(app.state.db) as db, db.begin():
        audit = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "appinstall.login"))
        )
        assert len(audit) == 4
        assert all(entry.user_id == 1 and entry.target == "1" for entry in audit)
        assert [entry.details for entry in audit] == [
            selection,
            selection,
            {"path": "/docs"},
            {"path": "/"},
        ]
        account = db.get(Account, 1)
        assert account is not None
        account.status = "suspended"
    assert (
        client.post(f"{own}/login", headers=headers(), json=selection).status_code
        == 404
    )
    assert len(calls) == 4


@pytest.mark.parametrize(
    ("grant", "message"),
    [
        ({"app": "joomla", "https": False}, "Issue SSL"),
        ({"app": "laravel", "https": False, "login_path": "/login"}, "Issue SSL"),
    ],
)
def test_quick_app_login_refuses_unavailable_or_cleartext_pages(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, grant: JsonValue, message: str
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        assert op == "appinstall.login"
        return grant

    monkeypatch.setattr(AgentClient, "call", call)
    client = TestClient(app, base_url=ORIGIN)
    reply = client.post(
        f"{BASE}/sites/1/apps/login", headers=headers(), json={"path": "/"}
    )
    assert reply.status_code == 409
    assert message in reply.json()["detail"]
    assert "url" not in reply.json()


def test_wordpress_manager_validates_site_ownership_csrf_and_queued_actions(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    calls: list[tuple[str, dict[str, JsonValue]]] = []
    inventory: JsonValue = {
        "ready": True,
        "native_updates": "off",
        "plugins": [],
        "themes": [
            {
                "name": "sample",
                "version": "1.0",
                "update_version": "1.1",
                "status": "active",
                "auto_update": "off",
            }
        ],
    }
    selection = {"installation_id": "12" * 16}

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        calls.append((op, params))
        if op == "wordpress.inspect":
            return inventory
        return {"changed": True}

    monkeypatch.setattr(AgentClient, "call", call)
    client = TestClient(app, base_url=ORIGIN)
    own = f"{BASE}/sites/1/wordpress"
    other = f"{BASE}/sites/2/wordpress"
    choice = {"action": "update", "kind": "theme", "slug": "sample"}
    body = {**selection, "change": choice}
    installation_id = selection["installation_id"]
    assert (
        client.get(f"{other}/{installation_id}", headers=headers()).status_code == 404
    )
    assert client.get(f"{own}/not-an-id", headers=headers()).status_code == 422
    assert client.post(other, headers=headers(), json=body).status_code == 404
    assert (
        client.post(own, headers={"Cookie": headers()["Cookie"]}, json=body).status_code
        == 403
    )
    assert (
        client.post(own, headers=headers(), json={**body, "path": "/blog"}).status_code
        == 422
    )
    for slug in ("--all", "https://example.net/a.zip", "x/y"):
        invalid = {**body, "change": {**choice, "slug": slug}}
        assert client.post(own, headers=headers(), json=invalid).status_code == 422
    for invalid_setting in (
        {"action": "core_auto_updates", "mode": "nightly"},
        {"action": "core_auto_updates", "mode": "off", "slug": "sample"},
        {"action": "auto_updates", "kind": "theme", "slug": "--all", "enabled": True},
        {
            "action": "auto_updates",
            "kind": "plugin",
            "slug": "sample",
            "enabled": "yes",
        },
    ):
        assert (
            client.post(
                own, headers=headers(), json={**selection, "change": invalid_setting}
            ).status_code
            == 422
        )
    assert not calls
    with Session(app.state.db) as db:
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "wordpress.inspect"))
            is None
        )
    response = client.get(
        f"{own}/{installation_id}", headers={"Cookie": headers()["Cookie"]}
    )
    assert response.status_code == 200
    assert response.json()["native_updates"] == "off"
    assert response.json()["core_auto_updates"] == "off"
    assert response.json()["themes"][0]["scheduled"] is False
    with Session(app.state.db) as db:
        assert db.scalar(select(ClientOperationBudget)) is None
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "wordpress.inspect"))
            is None
        )

    accepted = client.post(own, headers=headers(), json=body)
    assert accepted.status_code == 202
    assert client.post(own, headers=headers(), json=body).json() == accepted.json()
    another = {**selection, "change": {"action": "update_core"}}
    assert client.post(own, headers=headers(), json=another).status_code == 429
    job_id = int(accepted.json()["id"])
    with Session(app.state.db) as db:
        job = db.get(Job, job_id)
        assert job is not None and job.kind == wordpress.MANAGE
        record = db.scalar(select(AuditLog).where(AuditLog.target == f"job:{job_id}"))
        assert record is not None and record.details["change"] == choice
        identity: dict[str, JsonValue] = {
            "user": "alice",
            "domain": "alice.example.test",
        }
        agent = AgentClient(Path("/unused"))
        assert asyncio.run(wordpress.run_job(app.state.db, agent, job)) == {
            "changed": True
        }
        assert calls == [
            ("wordpress.inspect", {"site_id": identity, **selection}),
            (
                "wordpress.manage",
                {
                    "site_id": identity,
                    **selection,
                    "change": choice,
                    "operation_id": job_id,
                },
            ),
        ]
        account = db.get(Account, 1)
        assert account is not None
        account.status = "suspended"
        db.commit()
        with pytest.raises(ValueError, match="no longer available"):
            asyncio.run(wordpress.run_job(app.state.db, agent, job))
    assert len(calls) == 2


@pytest.mark.parametrize(
    ("change", "scheduled_change"),
    [
        (
            {"action": "core_auto_updates", "mode": "minor"},
            {"action": "update_core", "minor_only": True},
        ),
        (
            {"action": "core_auto_updates", "mode": "all"},
            {"action": "update_core", "minor_only": False},
        ),
        (
            {
                "action": "auto_updates",
                "kind": "plugin",
                "slug": "sample",
                "enabled": True,
            },
            {"action": "update", "kind": "plugin", "slug": "sample"},
        ),
        (
            {
                "action": "auto_updates",
                "kind": "theme",
                "slug": "sample",
                "enabled": True,
            },
            {"action": "update", "kind": "theme", "slug": "sample"},
        ),
        (
            {
                "action": "auto_updates",
                "kind": "theme",
                "slug": "sample",
                "enabled": False,
            },
            None,
        ),
    ],
)
def test_wordpress_auto_update_policy_is_audited_and_scheduled_on_the_verified_path(
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, JsonValue],
    scheduled_change: dict[str, JsonValue] | None,
) -> None:
    engine = app.state.db
    with Session(engine) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))

    installation_id = "12" * 16
    body = {"installation_id": installation_id, "change": change}
    reply = TestClient(app, base_url=ORIGIN).post(
        f"{BASE}/sites/1/wordpress", headers=headers(), json=body
    )
    assert reply.status_code == 202
    calls = []

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        calls.append((op, params))
        assert params["installation_id"] == installation_id
        if op == "wordpress.inspect":
            extension = {
                "name": "sample",
                "version": "1.0",
                "status": "active",
                "update_version": "1.1",
                "auto_update": "off",
            }
            return {
                "ready": True,
                "native_updates": "off",
                "plugins": [extension],
                "themes": [extension],
            }
        assert op == "wordpress.manage" and params["change"] == scheduled_change
        return {"changed": True}

    monkeypatch.setattr(AgentClient, "call", call)
    agent = AgentClient(Path("/unused"))
    job = jobs.claim_next_job(engine, include_kind=wordpress.MANAGE)
    assert job is not None
    outcome = asyncio.run(wordpress.run_job(engine, agent, job))
    assert isinstance(outcome, jobs.JobOutcome)
    jobs.finish_job(engine, job.id, outcome)
    assert [op for op, _ in calls] == ["wordpress.inspect"]
    with Session(engine) as db:
        rule = db.scalar(select(WordPressUpdateRule))
        audit = db.scalar(
            select(AuditLog).where(AuditLog.action == "wordpress.auto_updates")
        )
        assert audit is not None and audit.user_id == 1
        assert audit.details["installation_id"] == installation_id
        assert (rule is None) == (scheduled_change is None)

    wordpress.schedule_due(engine, wordpress._now() + timedelta(days=2))
    scheduled = jobs.claim_next_job(engine, include_kind=wordpress.MANAGE)
    if scheduled_change is None:
        assert scheduled is None
        return
    assert scheduled is not None and scheduled.params["scheduled"] is True
    assert asyncio.run(wordpress.run_job(engine, agent, scheduled)) == {"changed": True}
    assert calls[-1][1]["operation_id"] == scheduled.id


def test_wordpress_inspection_budget_is_shared_by_sites_on_the_account(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(app.state.db) as db, db.begin():
        for site_id in (1, 3):
            db.add(
                Site(
                    id=site_id,
                    account_id=1,
                    domain=f"site{site_id}.example.test",
                    php_version="8.3",
                )
            )
    calls = 0

    async def call(
        _agent: AgentClient, op: str, _params: dict[str, JsonValue]
    ) -> JsonValue:
        nonlocal calls
        assert op == "wordpress.inspect"
        calls += 1
        return {"ready": False, "native_updates": None, "plugins": [], "themes": []}

    monkeypatch.setattr(AgentClient, "call", call)
    client = TestClient(app, base_url=ORIGIN)
    installation_id = "12" * 16
    limit = client_budgets.LIMITS["wordpress_inspect"][0][1]
    for _ in range(limit):
        assert (
            client.get(
                f"{BASE}/sites/1/wordpress/{installation_id}", headers=headers()
            ).status_code
            == 200
        )
    limited = client.get(
        f"{BASE}/sites/3/wordpress/{installation_id}", headers=headers()
    )
    assert limited.status_code == 429
    assert 0 < int(limited.headers["Retry-After"]) <= 60
    assert client.get(f"{BASE}/sites/1/apps", headers=headers()).status_code == 429
    assert calls == limit
    with Session(app.state.db) as db:
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "wordpress.inspect"))
            is None
        )
        assert db.scalar(select(ClientOperationBudget)) is None


def test_wordpress_management_budget_precedes_job_and_audit_writes(
    app: FastAPI,
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
        for _ in range(client_budgets.LIMITS["wordpress_manage"][0][1]):
            client_budgets.reserve(db, 1, "wordpress_manage")
            db.flush()
    reply = TestClient(app, base_url=ORIGIN).post(
        f"{BASE}/sites/1/wordpress",
        headers=headers(),
        json={"installation_id": "12" * 16, "change": {"action": "update_core"}},
    )
    assert reply.status_code == 429 and int(reply.headers["Retry-After"]) > 0
    with Session(app.state.db) as db:
        assert db.scalar(select(Job).where(Job.kind == wordpress.MANAGE)) is None
        assert (
            db.scalar(
                select(AuditLog).where(
                    AuditLog.action == "job.enqueue",
                    AuditLog.details["kind"].as_string() == wordpress.MANAGE,
                )
            )
            is None
        )


def test_wordpress_recovered_receipt_sets_job_result(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = app.state.db
    with Session(engine) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
        job = jobs.enqueue(
            db,
            wordpress.MANAGE,
            {"site_id": 1, "owner_user_id": 1},
            account_id=1,
            user_id=1,
        )
        job_id = job.id
    job = jobs.claim_next_job(engine, include_kind=wordpress.MANAGE)
    assert job is not None and job.id == job_id
    state = "pending"

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        assert op == "wordpress.status"
        assert params == {
            "site_id": {"user": "alice", "domain": "alice.example.test"},
            "operation_id": job_id,
        }
        return {"state": state}

    monkeypatch.setattr(AgentClient, "call", call)
    agent = AgentClient(Path("/unused"))
    assert asyncio.run(wordpress.recover(engine, agent, job)) is None
    state = "committed"
    outcome = asyncio.run(wordpress.recover(engine, agent, job))
    assert outcome is not None
    jobs.finish_job(engine, job_id, outcome)
    with Session(engine) as db:
        settled = db.get(Job, job_id)
        assert settled is not None and settled.status == "ok"
        assert settled.result == {"changed": True}


def test_discovered_wordpress_updates_and_login_use_agent_installation_id(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    selection = {"installation_id": "12" * 16}
    identity = {"user": "alice", "domain": "alice.example.test"}

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        if op == "appinstall.list":
            assert params == {"site_id": identity}
            return [
                {
                    "app": "wordpress",
                    "path": "/blog",
                    "version": "7.0",
                    "discovered": True,
                    **selection,
                }
            ]
        if op == "appinstall.login":
            assert params == {"site_id": identity, **selection}
            return {
                "app": "wordpress",
                "https": True,
                "token": "12" * 16,
                "path": "/blog",
            }
        assert op == "wordpress.manage"
        assert (
            params["site_id"] == identity
            and params["installation_id"] == selection["installation_id"]
        )
        assert params["change"] == {"action": "update_core"}
        return {"changed": True}

    monkeypatch.setattr(AgentClient, "call", call)
    client = TestClient(app, base_url=ORIGIN)
    base = f"{BASE}/sites/1/apps"
    login = client.post(f"{base}/login", headers=headers(), json=selection)
    assert login.status_code == 200
    assert (
        login.json()["url"]
        == f"https://alice.example.test/blog/wp-login.php?lpanel_login=1#{'12' * 16}"
    )
    assert (
        client.post(
            f"{base}/update", headers=headers(), json={"path": "/blog"}
        ).status_code
        == 404
    )
    updated = client.post(
        f"{BASE}/sites/1/wordpress",
        headers=headers(),
        json={**selection, "change": {"action": "update_core"}},
    )
    assert updated.status_code == 202
    with Session(app.state.db) as db:
        job = db.get(Job, int(updated.json()["id"]))
        assert job is not None and job.kind == wordpress.MANAGE
        assert asyncio.run(
            wordpress.run_job(app.state.db, AgentClient(Path("/unused")), job)
        ) == {"changed": True}


def test_laravel_login_links_to_site_when_login_route_is_absent(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        assert op == "appinstall.login"
        return {"app": "laravel", "https": True, "login_path": "/"}

    monkeypatch.setattr(AgentClient, "call", call)
    client = TestClient(app, base_url=ORIGIN)
    reply = client.post(
        f"{BASE}/sites/1/apps/login", headers=headers(), json={"path": "/"}
    )
    assert reply.json() == {
        "url": "https://alice.example.test/",
        "note": "This Laravel app has no /login page.",
    }


@pytest.mark.parametrize(
    ("recipe", "path", "version"),
    [("joomla", "/cms", "5.4.11"), ("laravel", "/", "12.0.1")],
)
def test_quick_app_update_queues_the_installed_recipe(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, recipe: str, path: str, version: str
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    calls: list[dict[str, JsonValue]] = []

    async def call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        if op == "guard.audit":
            return {"event": None}
        assert params["site_id"] == {"user": "alice", "domain": "alice.example.test"}
        if op == "appinstall.list":
            return [
                {"app": "joomla", "path": "/cms", "version": "5.4.10"},
                {"app": "laravel", "path": "/", "version": "12.0.0"},
            ]
        assert op == "appinstall.update"
        calls.append(params)
        return {"updated": True, "version": version}

    monkeypatch.setattr(AgentClient, "call", call)
    update = f"{BASE}/sites/1/apps/update"
    with TestClient(app, base_url=ORIGIN) as client:
        assert (
            client.post(
                update, headers=headers(), json={"path": "/missing"}
            ).status_code
            == 404
        )
        assert (
            client.post(
                update, headers={"Cookie": headers()["Cookie"]}, json={"path": path}
            ).status_code
            == 403
        )

        response = client.post(update, headers=headers(), json={"path": path})
        assert response.status_code == 202, response.text
        job = f"{BASE}/jobs/{response.json()['id']}"
        assert client.get(job, headers=headers("bob")).status_code == 404
        until = monotonic() + 5
        while monotonic() < until:
            result = client.get(job, headers=headers()).json()
            if result["status"] in ("ok", "failed"):
                break
            sleep(0.025)
        assert result["status"] == "ok", result
        assert result["result"]["version"] == version
    assert calls == [
        {
            "site_id": {"user": "alice", "domain": "alice.example.test"},
            "path": path,
            "app": recipe,
        }
    ]
    with Session(app.state.db) as db:
        entry = db.scalars(
            select(AuditLog).where(
                AuditLog.action == "job.enqueue",
                AuditLog.target == f"job:{response.json()['id']}",
            )
        ).one()
        assert entry.user_id == 1


def test_admin_quick_app_settings_validate_versions_and_filter_the_client_catalog(
    app: FastAPI,
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    owner = TestClient(app, base_url=ORIGIN, headers=headers())
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    path = "/api/admin/apps"
    body = {"enabled": False, "default_version": "7.0"}
    assert owner.get(path, headers=headers("admin")).status_code == 403
    assert admin.get(path, headers=headers()).status_code == 401
    assert (
        admin.put(
            f"{path}/wordpress", headers={"X-CSRF-Token": "invalid"}, json=body
        ).status_code
        == 403
    )
    assert admin.put(f"{path}/joomla", json=body).status_code == 422
    assert (
        admin.put(
            f"{path}/wordpress", json={**body, "default_version": "7.0-alpha"}
        ).status_code
        == 422
    )
    assert admin.put(f"{path}/wordpress", json=body).json() == {
        "app": "wordpress",
        **body,
    }
    for constraint in ("~>12.0", "^ 12.0", ">=12., <13", "12.*.1", "12 ||"):
        assert (
            admin.put(
                f"{path}/laravel", json={"enabled": True, "default_version": constraint}
            ).status_code
            == 422
        )
    assert (
        admin.put(
            f"{path}/laravel", json={"enabled": True, "default_version": "^12.0"}
        ).status_code
        == 200
    )
    assert admin.get(path).json() == [
        {"app": "wordpress", **body},
        {"app": "joomla", "enabled": True, "default_version": None},
        {"app": "laravel", "enabled": True, "default_version": "^12.0"},
    ]
    assert owner.get(f"{BASE}/apps").json() == admin.get(path).json()[1:]
    disabled = owner.post(
        f"{BASE}/sites/1/appinstall",
        json={**APP_INSTALL, "app": "wordpress", "version": "7.0"},
    )
    assert disabled.status_code == 409
    assert "disabled" in disabled.json()["detail"]
    with Session(app.state.db) as db:
        entries = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "quick_app.settings")
                .order_by(AuditLog.id)
            )
        )
        assert [(entry.user_id, entry.target) for entry in entries] == [
            (3, "wordpress"),
            (3, "laravel"),
        ]


def test_hosting_tools_are_scoped_and_require_csrf(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    site_body = {"revision": 0, "redirects": [], "errors": [], "protection": []}
    cron_body = {"revision": 0, "jobs": []}
    with TestClient(app, base_url=ORIGIN, headers=headers()) as browser:
        for path, body in [
            (f"{BASE}/sites/2/tools", site_body),
            (f"{BASE}/accounts/2/cron-jobs", cron_body),
        ]:
            assert browser.get(path).status_code == 404
            assert browser.put(path, json=body).status_code == 404
            assert (
                browser.put(path, json=body, headers={CSRF_HEADER: "wrong"}).status_code
                == 403
            )
    assert fake_agent.calls == []


def test_cron_uses_plan_limit_and_verified_mailbox(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.execute(
            User.__table__.update()
            .where(User.id == 1)
            .values(email_verified_at=auth.utcnow(), email="o'connor+cron@example.test")
        )
        db.execute(Plan.__table__.update().where(Plan.id == 1).values(max_cron_jobs=1))
    job: dict[str, JsonValue] = {
        "id": "a" * 32,
        "schedule": "*/5 * * * *",
        "kind": {"type": "php", "php_version": "8.3", "script": "jobs/task.php"},
        "args": ["literal value"],
        "mail_output": True,
    }
    path = f"{BASE}/accounts/1/cron-jobs"
    empty: dict[str, JsonValue] = {
        "revision": 0,
        "jobs": [],
        "stats": {},
        "legacy_jobs": 1,
        "php_versions": ["8.3"],
    }
    applied: dict[str, JsonValue] = {
        **empty,
        "revision": 1,
        "jobs": [job],
        "legacy_jobs": 0,
        "stats": {"a" * 32: {"last_run": 100, "missed_runs": 3}},
    }

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_result(empty)
            listed = await browser.get(path)
            assert listed.json() == {**empty, "limit": 1}
            for script in ["/usr/bin/php", "../bob/task.php", "jobs/../task.php"]:
                fake_agent.queue_result(empty)
                rejected = await browser.put(
                    path,
                    json={
                        "revision": 0,
                        "jobs": [
                            {
                                **job,
                                "kind": {
                                    "type": "php",
                                    "php_version": "8.3",
                                    "script": script,
                                },
                            },
                        ],
                    },
                )
                assert rejected.status_code == 422
            fake_agent.queue_result(empty)
            over_limit = await browser.put(
                path, json={"revision": 0, "jobs": [job, {**job, "id": "b" * 32}]}
            )
            assert over_limit.status_code == 409
            fake_agent.queue_result(empty)
            fake_agent.queue_result(applied)
            saved = await browser.put(path, json={"revision": 0, "jobs": [job]})
            assert saved.status_code == 200, saved.text
            assert saved.json() == {**applied, "limit": 1}
            assert [call["op"] for call in fake_agent.calls] == [
                "account.cron_jobs"
            ] * 6 + ["account.set_cron_jobs"]
            assert (
                fake_agent.calls[-1]["params"]["recipient"]
                == "o'connor+cron@example.test"
            )
            assert fake_agent.calls[-1]["params"]["jobs"] == [job]
            assert fake_agent.calls[-1]["params"]["limit"] == 1

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        audit_event = db.scalars(
            select(AuditLog).where(AuditLog.action == "account.cron_jobs.update")
        ).one()
        assert audit_event.details == {"revision": 0, "job_count": 1}


def rules_with_hash(view: dict[str, JsonValue]) -> dict[str, JsonValue]:
    entries = view["protection"]
    assert isinstance(entries, list)
    return {
        **view,
        "credential_generation": "a" * 32,
        "protection": [
            {**entry, "hash": "$6$salt$" + "h" * 86}
            for entry in entries
            if isinstance(entry, dict)
        ],
    }


def test_site_tools_keep_passwords_out_of_responses_and_audit(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    path = f"{BASE}/sites/1/tools"
    initial: dict[str, JsonValue] = {
        "revision": 0,
        "redirects": [],
        "errors": [],
        "protection": [],
    }
    new_rules: dict[str, JsonValue] = {
        "revision": 1,
        "redirects": [
            {"path": "/old", "mode": "prefix", "status": 301, "target": "/new"}
        ],
        "errors": [{"path": "/404.html", "status": 404}],
        "protection": [{"path": "/private", "username": "guest"}],
    }
    stored = rules_with_hash(new_rules)
    password = "private testing password"
    requested = {
        **new_rules,
        "revision": 0,
        "protection": [{"path": "/private", "username": "guest", "password": password}],
    }

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_result(initial)
            fetched = await browser.get(path)
            assert fetched.json() == initial
            fake_agent.queue_result(initial)

            async def confirm_pending_rules() -> dict[str, JsonValue]:
                with Session(app.state.db) as db:
                    site = db.get(Site, 1)
                    assert site and site.site_tools == {
                        **initial,
                        "credential_generation": None,
                    }
                    assert site.pending_site_tools == stored
                return {"ok": True, "result": stored}

            fake_agent.queue_result(stored)
            fake_agent.queue_response(confirm_pending_rules())
            saved = await browser.put(path, json=requested)
            assert saved.status_code == 200, saved.text
            assert saved.json() == new_rules
            assert password not in saved.text
            assert "$6$" not in saved.text
            assert fake_agent.calls[-2]["op"] == "site.prepare_tools"
            assert (
                fake_agent.calls[-2]["params"]["protection"] == requested["protection"]
            )
            assert fake_agent.calls[-1]["op"] == "site.set_tools"
            params = fake_agent.calls[-1]["params"]
            assert (
                params["user"] == "alice" and params["domain"] == "alice.example.test"
            )
            assert params["rules"] == stored and password not in str(params)
            with Session(app.state.db) as db:
                assert {
                    "user": "alice",
                    "domain": "alice.example.test",
                    "php": "8.3",
                    "aliases": [],
                    "protected_paths": ["/private"],
                    "site_tools": stored,
                } in _rebuild_chunks(db)[0]["sites"]
            fake_agent.queue_result(stored)
            assert (await browser.put(path, json=requested)).status_code == 409
            app.state.license.dev = False
            fake_agent.queue_result(stored)
            fake_agent.queue_result({**initial, "revision": 2})
            fake_agent.queue_result({**initial, "revision": 2})
            removed = await browser.put(path, json={**initial, "revision": 1})
            assert removed.status_code == 200, removed.text
            fake_agent.queue_result({**initial, "revision": 2})
            denied = await browser.put(path, json={**requested, "revision": 2})
            assert denied.status_code == 402

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        assert db.scalar(select(Site.protected_paths).where(Site.id == 1)) is None
        events = db.scalars(
            select(AuditLog).where(AuditLog.action == "site.tools.update")
        ).all()
        assert len(events) == 2
        assert all(password not in str(event.details) for event in events)


@pytest.mark.parametrize("applied", [False, True])
@pytest.mark.parametrize("settle_by_rebuild", [False, True])
def test_site_tools_settles_lost_removal_reply(
    app: FastAPI,
    fake_agent: FakeAgent,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    applied: bool,
    settle_by_rebuild: bool,
) -> None:
    initial = rules_with_hash(
        {
            "revision": 1,
            "redirects": [],
            "errors": [],
            "protection": [{"path": "/private", "username": "guest"}],
        }
    )
    removed: dict[str, JsonValue] = {
        "revision": 2,
        "redirects": [],
        "errors": [],
        "protection": [],
    }
    with Session(app.state.db) as db, db.begin():
        db.add(
            Site(
                id=1,
                account_id=1,
                domain="alice.example.test",
                php_version="8.3",
                site_tools=initial,
                protected_paths=["/private"],
            )
        )
    now = monotonic_ns()
    monkeypatch.setattr(hosted_config, "monotonic_ns", lambda: now)
    path = f"{BASE}/sites/1/tools"

    def preview() -> None:
        with Session(app.state.db) as db:
            rebuild(
                db,
                app.state.agent,
                database_path=tmp_path / "panel.db",
                dry_run=True,
                user_id=None,
                ip=None,
            )

    async def exercise() -> None:
        nonlocal now
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            fake_agent.queue_result(initial)
            fake_agent.queue_result(removed)
            fake_agent.queue_response(b"")
            result = await browser.put(path, json={**removed, "revision": 1})
            assert result.status_code == 503, result.text
            with Session(app.state.db) as db:
                site = db.get(Site, 1)
                assert site is not None
                assert site.site_tools == initial
                assert site.pending_site_tools == {
                    **removed,
                    "credential_generation": None,
                }

            deadline = fake_agent.calls[-1]["params"]["dispatch_deadline_ns"]
            assert isinstance(deadline, int)
            now = deadline
            observed = removed if applied else initial
            fake_agent.queue_result(observed)
            if settle_by_rebuild:
                fake_agent.queue_result(
                    {"create": [], "change": [], "delete": [], "unmanaged": []}
                )
                await asyncio.to_thread(preview)
                call = fake_agent.calls[-1]
                assert call["op"] == "system.rebuild"
                entries = call["params"]["sites"]
                assert isinstance(entries, list) and isinstance(entries[0], dict)
                assert entries[0]["site_tools"] == {
                    **observed,
                    "credential_generation": observed.get("credential_generation"),
                }
            else:
                response = await browser.get(path)
                assert response.status_code == 200, response.text
                assert response.json()["revision"] == observed["revision"]

            with Session(app.state.db) as db:
                site = db.get(Site, 1)
                assert site is not None
                assert site.pending_site_tools is None
                assert site.protected_paths == (None if applied else ["/private"])

            fake_agent.queue_result(observed)
            fake_agent.queue_result(removed)
            fake_agent.queue_result(removed)
            result = await browser.put(
                path, json={**removed, "revision": observed["revision"]}
            )
            assert result.status_code == 200, result.text
            assert result.json() == removed

    asyncio.run(exercise())


def test_hosted_runtime_ownership_controls_and_plan_limits(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
        plan = db.get(Plan, 1)
        assert plan is not None
        db.add(Setting(key="python_apps_enabled", value=True))
        plan.runtime_limits = {"memory_mb": 192, "cpu_percent": 60, "tasks_max": 50}
    data = {
        "kind": "python",
        "version": "3.12.0",
        "path": "/app",
        "name": "demo",
        "args": ["serve.py"],
        "env": {"APP_SECRET": "secret for the app"},
    }
    app_id = "a" * 32
    view = {
        key: value for key, value in data.items() if key not in {"args", "env", "name"}
    }
    view.update(id=app_id, status="running", root="apps/demo", listening_mode="socket")
    own = f"{BASE}/sites/1/runtime"
    other = f"{BASE}/sites/2/runtime"

    async def test() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            assert (await client.get(other, headers=headers())).status_code == 404
            assert (
                await client.get(f"{other}/apps/{app_id}/logs", headers=headers())
            ).status_code == 404
            assert (
                await client.post(f"{other}/apps", headers=headers(), json=data)
            ).status_code == 404
            assert (
                await client.post(
                    f"{other}/apps/{app_id}",
                    headers=headers(),
                    json={"operation": "stop"},
                )
            ).status_code == 404
            assert (
                await client.post(
                    f"{own}/apps", headers={"Cookie": headers()["Cookie"]}, json=data
                )
            ).status_code == 403
            for invalid in (
                {"limits": {}},
                {"root": "apps/demo"},
                {"name": "apps/demo"},
                {"name": ".."},
            ):
                assert (
                    await client.post(
                        f"{own}/apps", headers=headers(), json={**data, **invalid}
                    )
                ).status_code == 422
            assert not fake_agent.calls
            fake_agent.queue_result(view)
            result = await client.post(f"{own}/apps", headers=headers(), json=data)
            assert result.status_code == 201, result.text
            assert result.json() == view
            assert fake_agent.calls[-1]["params"]["name"] == "demo"
            assert fake_agent.calls[-1]["params"]["app"] == {
                **{key: value for key, value in data.items() if key != "name"},
                "limits": {"memory_mb": 192, "cpu_percent": 60, "tasks_max": 50},
            }
            fake_agent.queue_result([view])
            fake_agent.queue_result(None)
            result = await client.get(own, headers=headers())
            assert result.json() == {
                "apps": [view],
                "node_enabled": False,
                "python_enabled": True,
                "redis_enabled": False,
                "redis": None,
            }
            for operation in ("stop", "start", "restart", "delete"):
                fake_agent.queue_result(view)
                result = await client.post(
                    f"{own}/apps/{app_id}",
                    headers=headers(),
                    json={"operation": operation},
                )
                assert result.status_code == 200
                assert fake_agent.calls[-1]["params"]["operation"] == operation
            fake_agent.queue_result({"text": "started"})
            logs = await client.get(f"{own}/apps/{app_id}/logs", headers=headers())
            assert logs.json() == {"text": "started"}
            assert logs.headers["Cache-Control"] == "no-store"

    asyncio.run(test())
    with Session(app.state.db) as db:
        entries = list(
            db.scalars(select(AuditLog).where(AuditLog.action.like("runtime.%")))
        )
        assert len(entries) == 10
        assert all("secret for the app" not in str(entry.details) for entry in entries)


def test_runtime_status_budget_is_shared_across_sites_in_an_account(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(client_budgets.LIMITS, "runtime_status", ((60, 1),))
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            [
                Site(
                    id=1, account_id=1, domain="alice.example.test", php_version="8.3"
                ),
                Site(
                    id=3, account_id=1, domain="other.example.test", php_version="8.3"
                ),
            ]
        )

    async def test() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            fake_agent.queue_result([])
            fake_agent.queue_result(None)
            alice = await client.get(f"{BASE}/sites/1/runtime", headers=headers())
            assert alice.status_code == 200

            limited = await client.get(f"{BASE}/sites/3/runtime", headers=headers())
            assert limited.status_code == 429
            assert 0 < int(limited.headers["Retry-After"]) <= 60
            assert len(fake_agent.calls) == 2

            fake_agent.queue_result([])
            fake_agent.queue_result(None)
            bob = await client.get(f"{BASE}/sites/2/runtime", headers=headers("bob"))
            assert bob.status_code == 200
            assert fake_agent.calls[-1]["params"]["user"] == "bob"

    asyncio.run(test())


def test_redis_settings_admin_host_and_private_account_credentials(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    settings = "/api/admin/runtime/redis"
    site = f"{BASE}/sites/1/runtime"
    credentials = {
        "socket": "/run/lpanel-cache-alice/redis.sock",
        "username": "cache",
        "password": "redis test secret",
        "memory_mb": 128,
    }
    admin_url = f"https://admin.example.test{settings}"

    async def test() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            assert (
                await client.get(settings, headers=headers("admin"))
            ).status_code == 403
            assert (await client.get(admin_url, headers=headers())).status_code == 401
            assert (
                await client.post(f"{site}/redis", headers=headers())
            ).status_code == 409
            assert (
                await client.post(f"{site}/redis", headers=headers("bob"))
            ).status_code == 404
            assert (
                await client.delete(f"{site}/redis", headers=headers("bob"))
            ).status_code == 404
            assert not fake_agent.calls
            fake_agent.queue_result({"runtimes": [], "redis_available": False})
            assert (
                await client.put(
                    admin_url, headers=headers("admin"), json={"enabled": True}
                )
            ).status_code == 409
            fake_agent.queue_result(
                {
                    "runtimes": [{"kind": "node", "version": "22.5.1"}],
                    "redis_available": True,
                }
            )
            status = await client.get(f"{BASE}/runtimes", headers=headers())
            assert status.json()["runtimes"] == []
            fake_agent.queue_result({"runtimes": [], "redis_available": True})
            assert (
                await client.put(
                    admin_url, headers=headers("admin"), json={"enabled": True}
                )
            ).json() == {"enabled": True, "available": True}
            fake_agent.queue_result(credentials)
            reply = await client.post(f"{site}/redis", headers=headers())
            assert reply.status_code == 201 and reply.json() == credentials
            assert reply.headers["Cache-Control"] == "no-store"
            assert fake_agent.calls[-1]["params"]["user"] == "alice"
            assert fake_agent.calls[-1]["params"]["limits"] == {
                "memory_mb": 256,
                "cpu_percent": 100,
                "tasks_max": 64,
            }
            fake_agent.queue_result({"runtimes": [], "redis_available": True})
            assert (
                await client.put(
                    admin_url, headers=headers("admin"), json={"enabled": False}
                )
            ).json()["enabled"] is False
            fake_agent.queue_result([])
            fake_agent.queue_result(credentials)
            reply = await client.get(site, headers=headers())
            assert reply.json() == {
                "apps": [],
                "node_enabled": False,
                "python_enabled": False,
                "redis_enabled": False,
                "redis": credentials,
            }
            assert (await client.get(site, headers=headers("bob"))).status_code == 404
            fake_agent.queue_result(None)
            assert (
                await client.delete(f"{site}/redis", headers=headers())
            ).status_code == 204

    asyncio.run(test())
    with Session(app.state.db) as db:
        entries = list(
            db.scalars(select(AuditLog).where(AuditLog.action.like("runtime.%")))
        )
        assert len(entries) == 6
        assert all("redis test secret" not in str(entry.details) for entry in entries)


def test_site_staging_protects_the_new_site_before_queueing(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    from lpanel.services import site_copy

    domain = "staging.alice.example.test"
    password = "private staging password"
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    assign_domain(app, domain)
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    for invalid_password in ["é" * 37, "private\u0085password"]:
        response = browser.post(
            f"{BASE}/sites/1/copy",
            json={
                "mode": "staging",
                "parts": "files",
                "staging_password": invalid_password,
            },
        )
        assert response.status_code == 422, response.text
    assert fake_agent.calls == []
    with Session(app.state.db) as db:
        assert db.scalar(select(Site).where(Site.domain == domain)) is None
    initial: dict[str, JsonValue] = {
        "revision": 0,
        "redirects": [],
        "errors": [],
        "protection": [],
    }
    protected = rules_with_hash(
        {**initial, "revision": 1, "protection": [{"path": "/", "username": "staging"}]}
    )

    async def exercise() -> int:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as browser,
        ):
            fake_agent.queue_result(
                {"docroot": f"/home/alice/web/{domain}/public_html"}
            )
            fake_agent.queue_result(initial)
            fake_agent.queue_result(initial)
            fake_agent.queue_result(protected)
            fake_agent.queue_result(protected)
            response = await browser.post(
                f"{BASE}/sites/1/copy",
                headers=headers(),
                json={
                    "mode": "staging",
                    "parts": "files",
                    "staging_password": password,
                },
            )
            assert response.status_code == 202, response.text
            assert password not in response.text
            return int(response.json()["job_id"])

    job_id = asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "site.create",
        "site.tools",
        "site.tools",
        "site.prepare_tools",
        "site.set_tools",
    ]
    assert fake_agent.calls[-2]["params"]["protection"] == [
        {"path": "/", "username": "staging", "password": password}
    ]
    with Session(app.state.db) as db:
        job = db.get_one(Job, job_id)
        assert job.kind == site_copy.KIND
        assert password not in str(job.params)
        destination = db.scalar(select(Site).where(Site.domain == domain))
        assert destination is not None and destination.protected_paths == ["/"]
        assert all(
            password not in str(event.details) for event in db.scalars(select(AuditLog))
        )


def test_site_clone_allows_multiple_databases_within_the_plan(app: FastAPI) -> None:
    database_ids = list(range(10, 15))
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).max_databases = 10
        db.add_all(
            [
                Site(
                    id=1, account_id=1, domain="alice.example.test", php_version="8.3"
                ),
                Site(
                    id=3, account_id=1, domain="clone.example.test", php_version="8.3"
                ),
                *(
                    Database(
                        id=id,
                        account_id=1,
                        name=f"alice_db{id}",
                        db_user=f"alice_db{id}",
                    )
                    for id in database_ids
                ),
            ]
        )
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    response = browser.post(
        f"{BASE}/sites/1/copy",
        json={
            "mode": "clone",
            "destination_site_id": 3,
            "database_ids": database_ids,
        },
    )
    assert response.status_code == 202, response.text
    with Session(app.state.db) as db:
        job = db.get_one(Job, int(response.json()["job_id"]))
        assert len(job.params["databases"]) == 5


@pytest.mark.parametrize("parts", ["database", "both"])
@pytest.mark.parametrize("backup_state", ["verified", "failed", "rollback"])
def test_site_push_captures_and_persists_backup_in_the_copy_transaction(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, parts: str, backup_state: str
) -> None:
    from lpanel.models import AccountBackup
    from lpanel.services import backups, site_copy

    with Session(app.state.db) as db, db.begin():
        account = db.get_one(Account, 1)
        account.provisioned_disk_mb = 123
        account.database_quota = {"database_bytes": 2**40, "file_bytes": 2**40}
        db.get_one(Plan, 1).max_databases = 4
        db.add_all(
            [
                Database(id=1, account_id=1, name="alice_live", db_user="alice_live"),
                Database(id=3, account_id=1, name="alice_stage", db_user="alice_stage"),
                Site(
                    id=1, account_id=1, domain="alice.example.test", php_version="8.3"
                ),
                Site(
                    id=3,
                    account_id=1,
                    domain="staging.alice.example.test",
                    php_version="8.3",
                    staging_copy={
                        "live_site_id": 1,
                        "databases": [{"live": 1, "staging": 3}],
                        "push_parts": ["both", "database"],
                    },
                ),
            ]
        )
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    path = f"{BASE}/sites/3/copy"
    body = {"mode": "push", "parts": parts}
    assert browser.post(path, json=body, headers={CSRF_HEADER: ""}).status_code == 403
    assert browser.post(path, json=body, headers=headers("bob")).status_code == 404
    assert (
        browser.post(path, json={"mode": "push", "parts": "files"}).status_code == 409
    )
    assert browser.post(path, json=body).status_code == 202
    assert jobs.claim_next_job(app.state.db, include_kind=backups.KIND) is None
    push = jobs.claim_next_job(app.state.db, include_kind=site_copy.KIND)
    assert push is not None
    calls = []
    confirmed = {
        "size_bytes": 100,
        "databases": [
            {
                "id": "1",
                "name": "alice_live",
                "db_user": "alice_live",
                "engine": "mariadb",
            }
        ],
        "site_fingerprint": "a" * 64,
    }

    async def agent_call(op, params):
        calls.append(op)
        if op == "site.copy_status":
            return {
                "state": "absent",
                **({"backup": confirmed} if backup_state == "rollback" else {}),
            }
        assert op == site_copy.KIND
        assert params["disk_bytes"] == 123 * 2**20
        assert params["parts"] == parts
        assert params["backup"]["snapshot_site"] == "alice.example.test"
        assert params["backup"]["databases"][0]["name"] == "alice_live"
        assert params["databases"][0]["live"] == "alice_live"
        if backup_state == "verified":
            return {"state": "installed", "backup": confirmed}
        return {"state": "pending"}

    monkeypatch.setattr(app.state.agent, "call", agent_call)
    outcome = asyncio.run(
        site_copy.run_job(app.state.db, app.state.agent, app.state.license, push)
    )
    if backup_state != "verified":
        assert outcome.reconcile
        with Session(app.state.db) as db, db.begin():
            job = db.get_one(Job, push.id)
            job.params = {**job.params, "dispatch_deadline_ns": 1}
        outcome = asyncio.run(site_copy.recover(app.state.db, app.state.agent, push))
        assert outcome is not None
    jobs.finish_job(app.state.db, push.id, outcome)
    backup_ok = backup_state == "verified"
    assert calls == (
        [site_copy.KIND] if backup_ok else [site_copy.KIND, "site.copy_status"]
    )
    with Session(app.state.db) as db:
        assert db.get_one(Job, push.id).status == ("ok" if backup_ok else "failed")
        backup = db.get_one(Job, push.params["backup_job_id"])
        archive = db.get_one(AccountBackup, backup.params["archive"])
        assert backup.status == ("failed" if backup_state == "failed" else "ok")
        assert archive.size_bytes == (None if backup_state == "failed" else 100)
        staging = db.get_one(Site, 3)
        assert staging.staging_copy is not None
        link = site_copy.StagingCopy.model_validate(staging.staging_copy)
        assert db.get_one(Database, 1).name == "alice_live"
        if backup_ok and parts != "files":
            assert link.databases[0].live != 1
            assert (
                db.get_one(Database, link.databases[0].live).pending_operation is None
            )
        else:
            assert link.databases[0].live == 1


@pytest.mark.parametrize("backup_state", ["restorable", "failed", "unrestorable"])
def test_wordpress_push_waits_for_a_verified_backup(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, backup_state: str
) -> None:
    from lpanel.models import AccountBackup
    from lpanel.services import backups

    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).max_databases = 3
        db.add(Account(id=3, owner_user_id=1, plan_id=1, username="aliceother"))
        db.flush()
        db.add_all(
            [
                Database(id=1, account_id=1, name="alice_live", db_user="alice_live"),
                Site(
                    id=1,
                    account_id=1,
                    domain="alice.example.test",
                    php_version="8.3",
                    ssl_enabled=True,
                ),
                Site(
                    id=4,
                    account_id=1,
                    domain="stage.alice.example.test",
                    php_version="8.3",
                    ssl_enabled=True,
                ),
                Site(
                    id=5,
                    account_id=3,
                    domain="other.example.test",
                    php_version="8.3",
                    ssl_enabled=True,
                ),
            ]
        )
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    body = {"mode": "push", "destination_site_id": 1, "installation_id": "1" * 32}
    path = BASE + "/sites/4/wordpress/copy"
    assert (
        browser.post(path, json={**body, "destination_site_id": 2}).status_code == 404
    )
    assert (
        browser.post(path, json={**body, "destination_site_id": 5}).status_code == 404
    )
    assert browser.post(path, json=body, headers={CSRF_HEADER: ""}).status_code == 403
    assert browser.post(path, json=body, headers=headers("bob")).status_code == 404
    assert browser.post(path, json=body).status_code == 202
    assert jobs.claim_next_job(app.state.db, include_kind=appinstall.INSTALL) is None

    backup = jobs.claim_next_job(app.state.db, include_kind=backups.KIND)
    assert backup is not None
    assert jobs.claim_next_job(app.state.db, include_kind=appinstall.INSTALL) is None
    if backup_state != "failed":
        with Session(app.state.db) as db, db.begin():
            archive = db.get_one(AccountBackup, backup.params["archive"])
            archive.size_bytes = 100
            archive.databases = [
                {
                    "id": "1",
                    "name": "alice_live",
                    "restore_unsupported_reason": "Unsupported storage engine"
                    if backup_state == "unrestorable"
                    else None,
                }
            ]
    jobs.finish_job(
        app.state.db,
        backup.id,
        jobs.JobOutcome(error="Backup failed" if backup_state == "failed" else None),
    )
    push = jobs.claim_next_job(app.state.db, include_kind=appinstall.INSTALL)
    assert push is not None
    calls = []

    async def agent_call(op, params=None, **_kwargs):
        calls.append(op)
        if op == "tools.ensure":
            return {}
        assert op == appinstall.INSTALL
        assert params["wordpress_copy"] == {
            "mode": "push",
            "source_domain": "stage.alice.example.test",
            "installation_id": "1" * 32,
            "backup_databases": ["alice_live"],
        }
        assert params["db_name"] != "alice_live"
        return {
            "database": params["db_name"],
            "app": "wordpress",
            "path": "/",
            "version": "7.0",
        }

    monkeypatch.setattr(app.state.agent, "call", agent_call)
    outcome = asyncio.run(
        appinstall.run_job(
            app.state.db, app.state.agent, "test-secret", app.state.license, push
        )
    )
    jobs.finish_job(app.state.db, push.id, outcome)
    backup_ok = backup_state == "restorable"
    with Session(app.state.db) as db:
        record = db.get_one(Job, push.id)
        assert db.get_one(Database, 1).name == "alice_live"
        assert record.status == ("ok" if backup_ok else "failed")
        if backup_ok:
            assert (
                db.get_one(Database, record.params["database_id"]).pending_operation
                is None
            )
        else:
            reason = (
                "backup did not complete"
                if backup_state == "failed"
                else "no restorable WordPress database"
            )
            assert reason in (record.error or "")
            assert list(
                db.scalars(select(Database.id).where(Database.account_id == 1))
            ) == [1]
    assert calls == (["tools.ensure", appinstall.INSTALL] if backup_ok else [])


@pytest.mark.parametrize(
    ("mode", "domain", "status"),
    [
        ("staging", "staging.alice.example.test", 202),
        ("staging", "destination.example.test", 409),
        ("clone", "destination.example.test", 202),
    ],
)
def test_wordpress_copy_queues_only_eligible_destinations(
    app: FastAPI, fake_agent: FakeAgent, mode: str, domain: str, status: int
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            [
                Site(
                    id=1, account_id=1, domain="alice.example.test", php_version="8.3"
                ),
                Site(
                    id=3,
                    account_id=1,
                    domain=domain,
                    php_version="8.3",
                    ssl_enabled=True,
                ),
            ]
        )

    async def exercise() -> str | None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            if mode == "staging" and status == 202:
                fake_agent.queue_result([])
            response = await client.post(
                f"{BASE}/sites/1/wordpress/copy",
                headers=headers(),
                json={
                    "mode": mode,
                    "destination_site_id": 3,
                    "installation_id": "a" * 32,
                },
            )
            assert response.status_code == status
            return str(response.json()["id"]) if status == 202 else None

    job_id = asyncio.run(exercise())
    with Session(app.state.db) as db:
        job = db.scalar(select(Job).where(Job.kind == appinstall.INSTALL))
        if status == 202:
            assert job is not None and str(job.id) == job_id
            assert job.params["source_site_id"] == 1
            assert job.params["site_id"] == 3
            assert job.params["wordpress_backup_job_id"] is None
        else:
            assert job is None


def test_wordpress_api_rejects_a_staging_source(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    stage = "stage.alice.example.test"
    with Session(app.state.db) as db, db.begin():
        db.add_all(
            [
                Site(
                    id=1,
                    account_id=1,
                    domain=stage,
                    php_version="8.3",
                    ssl_enabled=True,
                ),
                Site(
                    id=3,
                    account_id=1,
                    domain=f"nested.{stage}",
                    php_version="8.3",
                    ssl_enabled=True,
                ),
            ]
        )

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            body = {
                "mode": "staging",
                "destination_site_id": 3,
                "installation_id": "a" * 32,
            }
            path = f"{BASE}/sites/1/wordpress/copy"
            assert (
                await client.post(path, headers=headers("bob"), json=body)
            ).status_code == 404
            assert fake_agent.calls == []
            fake_agent.queue_result(
                [
                    {
                        "app": "wordpress",
                        "path": "/",
                        "version": "7.0",
                        "installation_id": body["installation_id"],
                        "staging_for": "alice.example.test",
                    }
                ]
            )
            result = await client.post(path, headers=headers(), json=body)
            assert result.status_code == 409
            assert "source of another staging copy" in result.json()["detail"]
            assert fake_agent.calls[0]["params"] == {
                "site_id": {"user": "alice", "domain": stage}
            }

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        assert db.scalar(select(Job).where(Job.kind == appinstall.INSTALL)) is None


def test_retained_app_file_removal_is_scoped_and_usage_can_be_refreshed(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    account = f"{BASE}/accounts/1"
    path = f"{account}/retained-app-files"
    tree = "a" * 32
    before = 10 * 2**20
    retained_size = 4 * 2**20

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            assert (await client.get(path, headers=headers("bob"))).status_code == 404
            assert (
                await client.delete(f"{path}/{tree}", headers=headers("bob"))
            ).status_code == 404
            assert (
                await client.delete(
                    f"{path}/{tree}", headers={"Cookie": headers()["Cookie"]}
                )
            ).status_code == 403
            assert fake_agent.calls == []
            fake_agent.queue_result([{"id": tree, "size_bytes": retained_size}])
            listed = await client.get(path, headers=headers())
            assert listed.json() == [{"id": tree, "size_bytes": retained_size}]
            fake_agent.queue_result({})
            assert (
                await client.delete(f"{path}/{tree}", headers=headers())
            ).status_code == 204
            fake_agent.queue_result([])
            assert (await client.get(path, headers=headers())).json() == []
            fake_agent.queue_result(
                {
                    "database_bytes": 0,
                    "database_complete": True,
                    "file_bytes": before - retained_size,
                }
            )
            refreshed = await client.post(
                f"{account}/database-quota/refresh", headers=headers()
            )
            assert refreshed.json()["file_bytes"] == before - retained_size
            accounts = (await client.get(f"{BASE}/accounts", headers=headers())).json()
            assert accounts[0]["disk_used_mb"] == 6
            assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
                ("appinstall.retained_list", {"user": "alice"}),
                ("appinstall.retained_delete", {"user": "alice", "id": tree}),
                ("appinstall.retained_list", {"user": "alice"}),
                ("db.quota_refresh", {"user": "alice"}),
            ]

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        record = db.scalar(
            select(AuditLog).where(AuditLog.action == "appinstall.retained_delete")
        )
        assert record is not None and record.user_id == 1


def test_wordpress_install_snapshots_an_admin_extension_set(app: FastAPI) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    client = TestClient(app, base_url=ORIGIN, headers=headers())
    endpoint = "/api/admin/apps/wordpress"
    selected = {"slug": "store", "plugins": ["woocommerce"], "theme": "storefront"}
    settings = {"enabled": True, "default_version": None, "wordpress_sets": [selected]}
    assert (
        client.put(endpoint, json=settings, headers=headers("admin")).status_code == 403
    )
    assert admin.put(endpoint, json=settings).status_code == 200
    catalog = client.get(f"{BASE}/apps").json()
    assert catalog[0]["wordpress_sets"] == [selected]
    body = {
        **APP_INSTALL,
        "app": "wordpress",
        "version": "7.0",
        "wordpress_set": "store",
    }
    assert (
        client.post(
            f"{BASE}/sites/1/appinstall", json={**body, "wordpress_set": "missing"}
        ).status_code
        == 409
    )
    response = client.post(f"{BASE}/sites/1/appinstall", json=body)
    assert response.status_code == 202
    assert (
        admin.put(endpoint, json={**settings, "wordpress_sets": []}).status_code == 200
    )
    with Session(app.state.db) as db:
        job = db.get_one(Job, int(response.json()["job_id"]))
        assert job.params["agent_params"]["wordpress_extensions"] == {
            "plugins": ["woocommerce"],
            "theme": "storefront",
        }


def test_git_repositories_require_ownership_csrf_and_scoped_https_keys(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    from base64 import b64encode
    from gzip import compress
    from hmac import digest

    from lpanel.models import GitDeployKey

    async def scenario() -> None:
        path = "/api/client/sites/2/git"
        settings = {"https_enabled": True, "deploy_on_push": True}
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as browser,
        ):
            denied = await browser.post(
                path, json={"name": "example"}, headers=headers("alice")
            )
            assert denied.status_code == 404
            denied = await browser.post(
                path,
                json={"name": "example"},
                headers={"Cookie": headers("bob")["Cookie"]},
            )
            assert denied.status_code == 403
            invalid = await browser.post(
                path, json={"name": "../example"}, headers=headers("bob")
            )
            assert invalid.status_code == 422

            fake_agent.queue_result({})
            created = await browser.post(
                path, json={"name": "example", **settings}, headers=headers("bob")
            )
            assert created.status_code == 201, created.text
            repo = created.json()
            repo_path = f"{path}/{repo['id']}"
            assert repo["status"] == "ready"
            assert repo["deploy_url"] == "http://bob.example.test/git-example/"
            assert fake_agent.calls[-1]["params"]["user"] == "bob"
            clone = repo["clone_url"]
            fetch = f"{clone}/git-upload-pack"
            push = f"{clone}/git-receive-pack"
            discovery = f"{clone}/info/refs?service=git-upload-pack"
            assert (
                await browser.get(discovery, headers=headers("bob"))
            ).status_code == 401
            assert (
                await browser.post(f"{repo_path}/deploy", headers=headers("alice"))
            ).status_code == 404
            denied = await browser.get(path, headers=headers("alice"))
            assert denied.status_code == 404
            assert repo["id"] not in denied.text
            denied = await browser.post(
                f"{repo_path}/keys",
                json={"label": "invalid", "can_deploy": True},
                headers=headers("bob"),
            )
            assert denied.status_code == 422

            credentials = []
            for can_push in (False, True):
                created = await browser.post(
                    f"{repo_path}/keys",
                    json={"label": "CI", "can_push": can_push},
                    headers=headers("bob"),
                )
                assert created.status_code == 201, created.text
                assert created.headers["cache-control"] == "no-store"
                key = created.json()
                assert not key["can_deploy"]
                credentials.append((key["id"], key["token"], key["csrf_token"]))
            (read_id, read_token, read_csrf), (write_id, write_token, push_csrf) = (
                credentials
            )
            assert read_csrf is None
            assert (
                push_csrf
                == digest(
                    write_token.encode(),
                    f"lpanel-git-push-csrf:{repo['id']}".encode(),
                    "sha256",
                ).hex()
            )
            assert (
                await browser.post(push, auth=("lpanel", read_token))
            ).status_code == 401
            assert (
                await browser.get(
                    discovery.replace("https:", "http:"), auth=("lpanel", read_token)
                )
            ).status_code == 404
            assert (
                await browser.get(
                    discovery, auth=("lpanel", read_token), headers={"Origin": ORIGIN}
                )
            ).status_code == 403

            fake_agent.queue_result({"data": "MDAwMA=="})
            response = await browser.get(discovery, auth=("lpanel", read_token))
            assert response.content == b"001e# service=git-upload-pack\n00000000"
            content = b"git test request" * 10_000
            fake_agent.queue_result({"data": b64encode(b"pack").decode()})
            response = await browser.post(
                fetch,
                auth=("lpanel", read_token),
                content=compress(content),
                headers={
                    "Content-Type": "application/x-git-upload-pack-request",
                    "Content-Encoding": "gzip",
                },
            )
            assert response.content == b"pack"
            assert fake_agent.git_transfers[-1] == b"\x01" + content + b"\x01"

            push_type = ("Content-Type", "application/x-git-receive-pack-request")
            call_count = len(fake_agent.calls)
            for proof_headers in (
                [],
                [(CSRF_HEADER, "bob-csrf")],
                [(CSRF_HEADER, write_token)],
                [(CSRF_HEADER, push_csrf), (CSRF_HEADER, push_csrf)],
            ):
                denied = await browser.post(
                    push,
                    auth=("lpanel", write_token),
                    content=b"push",
                    headers=[push_type, *proof_headers],
                )
                assert denied.status_code == 403, denied.text
            assert len(fake_agent.calls) == call_count

            fake_agent.queue_result({"data": "MDAwMA=="})
            response = await browser.post(
                push,
                auth=("lpanel", write_token),
                content=b"push",
                headers=[push_type, (CSRF_HEADER, push_csrf)],
            )
            assert response.status_code == 200, response.text
            assert fake_agent.calls[-1]["params"]["operation"] == {
                "action": "push",
                "deploy": None,
            }
            listed = await browser.get(path, headers=headers("bob"))
            assert listed.json()[0]["deployed_revision"] is None

            created = await browser.post(
                f"{repo_path}/keys",
                json={"label": "release CI", "can_push": True, "can_deploy": True},
                headers=headers("bob"),
            )
            assert created.status_code == 201, created.text
            deployment_key = created.json()
            assert deployment_key["can_deploy"]
            fake_agent.queue_result(
                {"data": "MDAwMA==", "deployment": {"revision": "a" * 40}}
            )
            response = await browser.post(
                push,
                auth=("lpanel", deployment_key["token"]),
                content=b"push",
                headers=[push_type, (CSRF_HEADER, deployment_key["csrf_token"])],
            )
            assert response.status_code == 200, response.text
            operation = fake_agent.calls[-1]["params"]["operation"]
            assert isinstance(operation, dict) and operation["action"] == "push"
            target = operation["deploy"]
            assert isinstance(target, dict)
            assert target["domain"] == "bob.example.test"
            assert target["name"] == "example"
            assert isinstance(target["attempt"], str) and len(target["attempt"]) == 32
            listed = await browser.get(path, headers=headers("bob"))
            assert listed.json()[0]["deployed_revision"] == "a" * 40
            assert all(
                secret not in listed.text
                for secret in (read_token, write_token, push_csrf)
            )

            with Session(app.state.db) as db:
                stored_key = db.get(GitDeployKey, write_id)
                assert (
                    stored_key is not None and stored_key.secret_hash not in write_token
                )
                audits = list(
                    db.scalars(select(AuditLog).where(AuditLog.action.like("git.%")))
                )
                assert {"git.push_requested", "git.deployment_result"} <= {
                    audit.action for audit in audits
                }
                assert write_token not in str([audit.details for audit in audits])
                assert push_csrf not in str([audit.details for audit in audits])

            revoked = await browser.delete(
                f"{repo_path}/keys/{read_id}", headers=headers("bob")
            )
            assert revoked.status_code == 204
            assert (
                await browser.get(discovery, auth=("lpanel", read_token))
            ).status_code == 401
            fake_agent.queue_result({})
            assert (
                await browser.delete(repo_path, headers=headers("bob"))
            ).status_code == 204
            assert (
                await browser.get(discovery, auth=("lpanel", write_token))
            ).status_code == 401

    asyncio.run(scenario())


def test_git_deployment_reconciles_a_lost_reply_and_retries_after_agent_unavailability(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    from lpanel.db import db_path
    from lpanel.models import GitRepository
    from lpanel.services.git_repositories import run_deployment_recovery

    async def scenario() -> None:
        path = "/api/client/sites/2/git"
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as client,
        ):
            fake_agent.queue_result({})
            created = await client.post(path, json={"name": "release"})
            assert created.status_code == 201, created.text
            repo_id = created.json()["id"]
            deploy = f"{path}/{repo_id}/deploy"

            fake_agent.queue_response(b"")
            fake_agent.queue_result({"revision": "a" * 40})
            result = await client.post(deploy)
            assert result.status_code == 200, result.text
            assert result.json()["deployed_revision"] == "a" * 40
            written, recovered = [
                call["params"]["operation"] for call in fake_agent.calls[-2:]
            ]
            assert isinstance(written, dict) and written["action"] == "deploy"
            assert recovered == {
                "action": "deployment_status",
                "target": written["target"],
            }

            fake_agent.queue_error("conflict", "Invalid release.")
            fake_agent.queue_result({})
            assert (await client.post(deploy)).status_code == 409
            [repo] = (await client.get(path)).json()
            assert repo["deployed_revision"] == "a" * 40
            assert repo["deploy_error"] == "Invalid release."

            fake_agent.queue_response(b"")
            fake_agent.queue_response(b"")
            assert (await client.post(deploy)).status_code == 503
            [repo] = (await client.get(path)).json()
            assert repo["deployed_revision"] == "a" * 40
            assert repo["deploy_error"] == "Deployment confirmation is pending."
            with Session(app.state.db) as db:
                stored = db.get(GitRepository, repo_id)
                assert stored is not None and stored.pending_deployment is not None
                attempt = stored.pending_deployment

            fake_agent.queue_result({"revision": "b" * 40})
            stop = asyncio.Event()
            task = asyncio.create_task(
                run_deployment_recovery(
                    app.state.db,
                    app.state.agent,
                    db_path(app.state.settings.db_url),
                    stop,
                )
            )
            try:
                async with asyncio.timeout(5):
                    while True:
                        [repo] = (await client.get(path)).json()
                        if repo["deployed_revision"] == "b" * 40:
                            break
                        await asyncio.sleep(0.01)
                assert repo["deploy_error"] is None
                assert fake_agent.calls[-1]["params"]["operation"] == {
                    "action": "deployment_status",
                    "target": {
                        "name": "release",
                        "domain": "bob.example.test",
                        "attempt": attempt,
                    },
                }
                with Session(app.state.db) as db:
                    stored = db.get(GitRepository, repo_id)
                    assert stored is not None and stored.pending_deployment is None
            finally:
                stop.set()
                await task

            obstruction = "deployment path is already in use"
            fake_agent.queue_error("conflict", obstruction)
            fake_agent.queue_result({"error": obstruction})
            assert (await client.post(deploy)).status_code == 409
            [repo] = (await client.get(path)).json()
            assert repo["deployed_revision"] == "b" * 40
            assert repo["deploy_error"] == obstruction
            with Session(app.state.db) as db:
                stored = db.get(GitRepository, repo_id)
                assert stored is not None and stored.pending_deployment is None

            fake_agent.queue_result({"revision": "c" * 40})
            result = await client.post(deploy)
            assert result.status_code == 200, result.text
            assert result.json()["deployed_revision"] == "c" * 40
            assert result.json()["deploy_error"] is None

            # If the original response was lost, status still identifies the
            # obstruction and allows retirement with the obstructing file in place.
            fake_agent.queue_response(b"")
            fake_agent.queue_response(b"")
            assert (await client.post(deploy)).status_code == 503
            fake_agent.queue_result({"error": obstruction})
            fake_agent.queue_result({})
            assert (await client.delete(f"{path}/{repo_id}")).status_code == 204
            assert [
                call["params"]["operation"]["action"] for call in fake_agent.calls[-2:]
            ] == [
                "deployment_status",
                "retire",
            ]

    asyncio.run(scenario())


def test_git_transfer_admission_limits_a_client_before_reading_the_body(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    from collections.abc import AsyncIterator

    with Session(app.state.db) as db, db.begin():
        db.add(Account(id=4, owner_user_id=1, plan_id=1, username="secondalice"))
        db.flush()
        db.add_all(
            [
                Site(
                    id=1, account_id=1, domain="alice.example.test", php_version="8.3"
                ),
                Site(
                    id=4, account_id=4, domain="second.example.test", php_version="8.3"
                ),
            ]
        )

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):

            async def repository(site_id: int, user: str) -> tuple[str, str]:
                path = f"/api/client/sites/{site_id}/git"
                fake_agent.queue_result({})
                response = await client.post(
                    path,
                    json={"name": "project", "https_enabled": True},
                    headers=headers(user),
                )
                assert response.status_code == 201, response.text
                repo = response.json()
                response = await client.post(
                    f"{path}/{repo['id']}/keys",
                    json={"label": "CI"},
                    headers=headers(user),
                )
                assert response.status_code == 201, response.text
                return repo["clone_url"], response.json()["token"]

            alice, alice_key = await repository(1, "alice")
            second, second_key = await repository(4, "alice")
            bob, bob_key = await repository(2, "bob")
            reading = asyncio.Event()
            finish = asyncio.Event()
            fetch_headers = {"Content-Type": "application/x-git-upload-pack-request"}

            async def slow_body() -> AsyncIterator[bytes]:
                reading.set()
                await finish.wait()
                yield b""

            async def unexpected_body() -> AsyncIterator[bytes]:
                pytest.fail("A rejected Git transfer tried to read the body.")
                yield b""

            async def fetch(
                url: str, key: str, content: AsyncIterator[bytes]
            ) -> Response:
                return await client.post(
                    f"{url}/git-upload-pack",
                    auth=("lpanel", key),
                    headers=fetch_headers,
                    content=content,
                )

            first = asyncio.create_task(fetch(alice, alice_key, slow_body()))
            try:
                async with asyncio.timeout(5):
                    await reading.wait()
                    for _ in range(4):
                        assert (
                            await fetch(second, second_key, unexpected_body())
                        ).status_code == 429
                    assert (
                        await fetch(alice, "invalid", unexpected_body())
                    ).status_code == 401
                    fake_agent.queue_result({"data": "MDAwMA=="})
                    discovery = "/info/refs?service=git-upload-pack"
                    result = await client.get(bob + discovery, auth=("lpanel", bob_key))
                    assert result.status_code == 200, result.text
            finally:
                finish.set()
                assert (await first).status_code == 400

            fake_agent.queue_result({"data": "MDAwMA=="})
            result = await client.get(second + discovery, auth=("lpanel", second_key))
            assert result.status_code == 200, result.text

    asyncio.run(scenario())


def test_runtime_admin_settings_package_jobs_and_plan_gating(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
        plan = db.get_one(Plan, 1)
        plan.allow_node = False
        plan.allow_redis = False
        db.add(Setting(key="redis_enabled", value=True))
    admin = "https://admin.example.test/api/admin/runtime"
    own = f"{BASE}/sites/1/runtime"
    updates = {"node_enabled": True, "python_enabled": True}
    inventory = {
        "runtimes": [{"kind": "node", "version": "24.3.0", "managed": True}],
        "redis_version": "7.0.15",
        "redis_available": True,
        "port_network_available": True,
        "node_lts": [22, 24, 26],
    }

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            assert (
                await client.put(
                    "/api/admin/runtime", headers=headers("admin"), json=updates
                )
            ).status_code == 403
            assert (
                await client.put(admin, headers=headers(), json=updates)
            ).status_code == 401
            assert (
                await client.put(
                    admin, headers={"Cookie": headers("admin")["Cookie"]}, json=updates
                )
            ).status_code == 403
            fake_agent.queue_result(inventory)
            status = await client.get(admin, headers=headers("admin"))
            assert status.json()["node_enabled"] is False
            assert status.json()["python_enabled"] is False
            assert status.json()["inventory"]["port_network_available"] is True
            changed = await client.put(admin, headers=headers("admin"), json=updates)
            assert changed.json() == updates
            assert (
                await client.post(
                    f"{admin}/packages",
                    headers=headers("admin"),
                    json={"action": "node_install", "major": 99},
                )
            ).status_code == 422
            assert (
                await client.post(
                    f"{admin}/packages",
                    headers={"Cookie": headers("admin")["Cookie"]},
                    json={"action": "network_install"},
                )
            ).status_code == 403
            queued = await client.post(
                f"{admin}/packages",
                headers=headers("admin"),
                json={"action": "node_install", "major": 24},
            )
            assert queued.status_code == 202, queued.text
            repeat = await client.post(
                f"{admin}/packages",
                headers=headers("admin"),
                json={"action": "node_install", "major": 24},
            )
            assert repeat.json() == queued.json()
            assert (
                await client.post(
                    f"{admin}/packages",
                    headers=headers("admin"),
                    json={"action": "redis_install"},
                )
            ).status_code == 409

            body = {
                "kind": "node",
                "version": "24.3.0",
                "path": "/",
                "name": "demo",
                "args": ["server.js"],
                "listening_mode": "port",
            }
            assert (
                await client.post(f"{own}/apps", headers=headers(), json=body)
            ).status_code == 409
            assert (
                await client.post(f"{own}/redis", headers=headers())
            ).status_code == 409
            fake_agent.queue_result([])
            fake_agent.queue_result(None)
            site = await client.get(own, headers=headers())
            assert site.json()["node_enabled"] is False
            assert site.json()["python_enabled"] is True
            assert site.json()["redis_enabled"] is False

            with Session(app.state.db) as db, db.begin():
                plan = db.get_one(Plan, 1)
                plan.allow_node = True
                plan.runtime_limits = {
                    "memory_mb": 192,
                    "cpu_percent": 60,
                    "tasks_max": 50,
                    "build_minutes": 7,
                }
            fake_agent.queue_result({"framework": "next"})
            detected = await client.get(f"{own}/framework/demo", headers=headers())
            assert detected.json() == {"framework": "next"}

    asyncio.run(exercise())


def test_hosted_build_jobs_require_app_ownership_and_allow_cancellation(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    from lpanel.db import db_path
    from lpanel.services import runtime_jobs

    with Session(app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
        db.add(Setting(key="node_apps_enabled", value=True))
        db.get_one(Plan, 1).runtime_limits = {
            "memory_mb": 192,
            "cpu_percent": 60,
            "tasks_max": 50,
            "build_minutes": 7,
        }
    app_id = "a" * 32
    endpoint = f"{BASE}/sites/1/runtime/apps/{app_id}/jobs"
    view = {
        "id": app_id,
        "kind": "node",
        "version": "24.3.0",
        "path": "/",
        "root": "apps/demo",
        "listening_mode": "port",
        "status": "stopped",
    }

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as client,
        ):
            assert (
                await client.post(
                    endpoint, headers=headers("bob"), json={"operation": "build"}
                )
            ).status_code == 404
            fake_agent.queue_result(view)
            queued = await client.post(
                endpoint, headers=headers(), json={"operation": "build"}
            )
            assert queued.status_code == 202, queued.text
            job_id = int(queued.json()["job_id"])
            cancel = f"{BASE}/runtime/jobs/{job_id}"
            assert (
                await client.delete(cancel, headers=headers("bob"))
            ).status_code == 404
            assert (
                await client.delete(cancel, headers={"Cookie": headers()["Cookie"]})
            ).status_code == 403
            assert (
                await client.get(f"{BASE}/jobs/{job_id}", headers=headers("bob"))
            ).status_code == 404
            with Session(app.state.db, expire_on_commit=False) as db, db.begin():
                job = db.get_one(Job, job_id)
                job.status = "running"
            fake_agent.queue_result(view)
            fake_agent.queue_result(
                {"status": "running", "phase": "build", "lines": ["Compiling"]}
            )
            path = db_path(app.state.settings.db_url)
            agent = AgentClient(fake_agent.socket_path)
            step = await asyncio.to_thread(
                runtime_jobs._step, app.state.db, agent, path, job, start=True
            )
            assert step.lines == ["Compiling"]
            call = fake_agent.calls[-1]["params"]
            assert call["minutes"] == 7
            assert call["limits"] == {
                "memory_mb": 192,
                "cpu_percent": 60,
                "tasks_max": 50,
            }
            assert (
                await client.get(f"{BASE}/jobs/{job_id}", headers=headers())
            ).json()["result"]["lines"] == ["Compiling"]
            assert (await client.delete(cancel, headers=headers())).status_code == 204
            fake_agent.queue_result(
                {"status": "cancelled", "phase": "build", "lines": ["Compiling"]}
            )
            outcome = await runtime_jobs.build(
                app.state.db, agent, path, job, recover=True
            )
            assert outcome.error == "The app job was cancelled."
            assert fake_agent.calls[-1]["params"]["action"] == "build_cancel"

    asyncio.run(exercise())


def test_plan_php_policy_controls_site_creation_switching_and_app_install(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    domain = "alice.example.test"
    assign_domain(app, domain)
    with Session(app.state.db) as db, db.begin():
        plan = db.get_one(Plan, 1)
        plan.php_allowed_versions = ["8.5", "8.6"]
        plan.php_default_version = "8.6"

    async def exercise() -> None:
        inventory = {
            "distro": "Ubuntu",
            "kernel": None,
            "uptime_seconds": None,
            "load": None,
            "memory": None,
            "disk": None,
            "php_versions": ["8.3", "8.5", "8.6"],
            "php_default": "8.3",
            "version": "dev",
            "health": {"status": "ok", "recovery_errors": []},
        }
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
        ):
            path = BASE + "/sites"
            body = {"account_id": 1, "domain": domain}
            refused = await browser.post(path, json={**body, "php_version": "8.3"})
            assert refused.status_code == 422, refused.text
            assert not fake_agent.calls
            fake_agent.queue_result(inventory)
            catalog = await browser.get(
                path + "/php-versions", params={"account_id": 1}
            )
            assert catalog.json() == {
                "versions": ["8.5", "8.6"],
                "default_version": "8.6",
            }
            fake_agent.queue_result(inventory)
            fake_agent.queue_result({"docroot": "/fixture"})
            created = await browser.post(path, json=body)
            assert created.status_code == 201, created.text
            assert created.json()["php_version"] == "8.6"
            assert fake_agent.calls[-1]["params"]["php"] == "8.6"
            site = f"{path}/{created.json()['id']}"
            with Session(app.state.db) as db, db.begin():
                plan = db.get_one(Plan, 1)
                plan.php_allowed_versions = ["8.5"]
                plan.php_default_version = "8.5"
            before = len(fake_agent.calls)
            denied = await browser.patch(site + "/php", json={"php_version": "8.3"})
            assert denied.status_code == 422, denied.text
            install = await browser.post(site + "/appinstall", json=APP_INSTALL)
            assert install.status_code == 409, install.text
            assert "PHP 8.6" in install.json()["detail"]
            assert len(fake_agent.calls) == before
            assert (await browser.get(path)).json()[0]["php_version"] == "8.6"

            fake_agent.queue_result({"php": "8.5"})
            changed = await browser.patch(site + "/php", json={"php_version": "8.5"})
            assert changed.status_code == 200, changed.text
            assert changed.json()["php_version"] == "8.5"

    asyncio.run(exercise())


def test_cli_php_and_cron_respect_plan_ownership_and_csrf(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).php_allowed_versions = ["8.5", "8.6"]

    async def exercise() -> None:
        installed = {
            "php_versions": ["8.3", "8.5", "8.6"],
            "php_cli_versions": ["8.3", "8.5", "8.6"],
            "php_default": "8.3",
        }
        cron = {
            "revision": 0,
            "jobs": [],
            "stats": {},
            "legacy_jobs": 0,
            "php_versions": ["8.3", "8.5", "8.6"],
        }
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as browser,
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin,
        ):
            path = BASE + "/ssh/1/php"
            admin_path = "/api/admin/tools/ssh/1/php"
            assert (await browser.get(BASE + "/ssh/2/php")).status_code == 404
            assert (
                await browser.patch(
                    path, json={"version": "8.5"}, headers={CSRF_HEADER: "wrong"}
                )
            ).status_code == 403
            assert (
                await browser.patch(admin_path, json={"version": "8.5"})
            ).status_code == 403
            assert (
                await admin.patch(
                    admin_path, json={"version": "8.5"}, headers={CSRF_HEADER: "wrong"}
                )
            ).status_code == 403
            assert not fake_agent.calls

            fake_agent.queue_result(installed)
            denied = await browser.patch(path, json={"version": "8.3"})
            assert denied.status_code == 422, denied.text
            fake_agent.queue_result(installed)
            saved = await browser.patch(path, json={"version": "8.5"})
            assert saved.json() == {
                "versions": ["8.5", "8.6"],
                "selected_version": "8.5",
                "effective_version": "8.5",
            }
            fake_agent.queue_result(installed)
            changed = await admin.patch(admin_path, json={"version": "8.6"})
            assert changed.json()["selected_version"] == "8.6"

            fake_agent.queue_result(cron)
            endpoint = BASE + "/accounts/1/cron-jobs"
            assert (await browser.get(endpoint)).json()["php_versions"] == [
                "8.5",
                "8.6",
            ]
            fake_agent.queue_result(cron)
            resp = await browser.put(
                endpoint,
                json={
                    "revision": 0,
                    "jobs": [
                        {
                            "id": "a" * 32,
                            "schedule": "* * * * *",
                            "kind": {
                                "type": "php",
                                "php_version": "8.3",
                                "script": "tasks.php",
                            },
                            "args": [],
                            "mail_output": False,
                        }
                    ],
                },
            )
            assert resp.status_code == 422, resp.text
            assert [call["op"] for call in fake_agent.calls][-2:] == [
                "account.cron_jobs"
            ] * 2

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        assert db.get_one(Account, 1).php_cli_version == "8.6"
        rows = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "account.php_cli.update")
            .order_by(AuditLog.id)
        ).all()
        assert [(row.user_id, row.details) for row in rows] == [
            (1, {"version": "8.5"}),
            (3, {"version": "8.6"}),
        ]


def test_package_output_is_admin_only_and_validates_buffer(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(
            Job(
                id=9,
                kind="php.manage",
                params={"action": "install", "version": "8.6"},
                status="running",
            )
        )

    async def exercise() -> None:
        path = "/api/admin/jobs/9/output"
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as client,
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin,
        ):
            assert (await client.get(path)).status_code == 403
            assert (await admin.get(path, headers=headers("alice"))).status_code in {
                401,
                403,
            }
            assert (await client.get(BASE + "/jobs/9/output")).status_code == 404
            assert (await admin.get("/api/admin/jobs/2/output")).status_code == 404
            assert not fake_agent.calls
            log = {
                "lines": [{"kind": "output", "text": "Unpacking php8.6-cli"}],
                "trimmed": 17,
            }
            fake_agent.queue_result(log)
            result = await admin.get(path)
            assert result.json() == log
            assert result.headers["cache-control"] == "no-store"
            assert fake_agent.calls[-1]["params"] == {"job_id": "9"}
            fake_agent.queue_result(
                {"lines": [{"kind": "output", "text": "x" * 2048}] * 129, "trimmed": 0}
            )
            assert (await admin.get(path)).json() == {"lines": [], "trimmed": 0}

    asyncio.run(exercise())
