import asyncio
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from lpanel import main
from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import migrate
from lpanel.main import create_app
from lpanel.models import Account, AuditLog, Certificate, Job, Plan, Site, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, jobs, ssl

ADMIN = {
    "Cookie": f"{SESSION_COOKIE}=admin; {CSRF_COOKIE}=csrf",
    CSRF_HEADER: "csrf",
}

type Panel = tuple[FastAPI, TestClient, str, int, int]
type WaitForJob = Callable[[TestClient, int], dict[str, Any]]


@pytest.fixture
def panel(
    tmp_path: Path, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> Panel:
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        agent_socket=fake_agent.socket_path,
        license_dev="1",
        license_token_file=tmp_path / "license.token",
    )
    migrate(settings.db_url)
    monkeypatch.setattr(jobs, "POLL_INTERVAL", 0.1)
    app = create_app(settings)
    with Session(app.state.db) as db, db.begin():
        admin = User(username="admin", password_hash="unused", role="admin", name="A")
        owner = User(
            email="owner@example.test", password_hash="unused", role="client", name="B"
        )
        plan = Plan(
            slug="starter",
            name="Starter",
            description="",
            price_cents=0,
            currency="USD",
            period="monthly",
            disk_mb=1,
            bandwidth_gb=1,
            max_sites=1,
            max_databases=1,
        )
        db.add_all([admin, owner, plan])
        db.flush()
        account = Account(owner_user_id=owner.id, plan_id=plan.id, username="tenant")
        db.add(account)
        db.flush()
        site = Site(
            account_id=account.id,
            domain="example.test",
            aliases=["www.example.test"],
            php_version="8.3",
        )
        db.add(site)
        for user, token in [(admin, "admin"), (owner, "owner")]:
            db.add(
                LoginSession(
                    user_id=user.id,
                    token_hash=auth.token_hash(token),
                    csrf_token="csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )
        db.flush()
        site_path = f"/api/admin/sites/{site.id}"
        admin_id, site_id = admin.id, site.id
    return (
        app,
        TestClient(app, base_url=f"https://{settings.admin_domain}"),
        site_path,
        admin_id,
        site_id,
    )


@pytest.fixture
def wait_for_job(wait_for_job_completion: Callable[[int], None]) -> WaitForJob:
    def read_job(browser: TestClient, job_id: int) -> dict[str, Any]:
        wait_for_job_completion(job_id)
        response = browser.get(f"/api/admin/jobs/{job_id}", headers=ADMIN)
        assert response.status_code == 200
        return response.json()

    return read_job


def test_restricted_license_blocks_ssl_issuance(panel: Panel) -> None:
    app, browser, site_path, _, _ = panel
    app.state.license.dev = False

    response = browser.post(f"{site_path}/ssl", headers=ADMIN)

    assert response.status_code == 402
    assert response.json()["code"] == "license_restricted"
    with Session(app.state.db) as db:
        assert db.scalars(select(Job)).first() is None


def test_issuance_requires_admin_host_role_and_csrf_and_audits_enqueue(
    panel: Panel, fake_agent: FakeAgent
) -> None:
    app, browser, site_path, admin_id, _ = panel
    issue_path = f"{site_path}/ssl"
    wrong_host = {**ADMIN, "Host": "panel.example.test"}
    owner_cookie = {
        **ADMIN,
        "Cookie": f"{SESSION_COOKIE}=owner; {CSRF_COOKIE}=csrf",
    }
    assert browser.post(issue_path).status_code == 401
    assert browser.post(issue_path, headers=wrong_host).status_code == 403
    assert browser.get(site_path, headers=wrong_host).status_code == 403
    assert browser.post(issue_path, headers=owner_cookie).status_code == 401
    assert browser.get(site_path, headers=owner_cookie).status_code == 401
    assert (
        browser.post(issue_path, headers={"Cookie": ADMIN["Cookie"]}).status_code == 403
    )
    assert browser.post("/api/admin/sites/999/ssl", headers=ADMIN).status_code == 404
    assert browser.get("/api/admin/sites/999", headers=ADMIN).status_code == 404

    site = browser.get(site_path, headers=ADMIN).json()
    assert site["ssl_enabled"] is False
    assert site["certificate"] is None

    response = browser.post(issue_path, headers=ADMIN)
    assert response.status_code == 202
    job = response.json()
    assert job["kind"] == "ssl.issue"
    assert job["status"] == "queued"
    assert browser.post(issue_path, headers=ADMIN).json()["id"] == job["id"]
    assert fake_agent.calls == []
    with Session(app.state.db) as db:
        queued = db.scalars(select(Job)).one()
        assert queued.account_id is None
        entry = db.scalars(select(AuditLog)).one()
        assert (entry.action, entry.target, entry.user_id) == (
            "job.enqueue",
            f"job:{job['id']}",
            admin_id,
        )


def test_worker_persists_issuance_status_and_keeps_installed_cert_on_failure(
    panel: Panel,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    wait_for_job: WaitForJob,
) -> None:
    app, browser, site_path, _, site_id = panel
    issue_path = f"{site_path}/ssl"
    fake_agent.queue_result(None)
    fake_agent.queue_error("command_failed", "private diagnostic")
    fake_agent.queue_result(None)
    fake_agent.queue_result({"expires_at": "2099-06-15T13:34:56+01:00"})
    fake_agent.queue_result(None)
    fake_agent.queue_result({"expires_at": "2099-09-15T12:34:56"})
    fake_agent.queue_result({"expires_at": None})
    expires_at = "2099-06-15T12:34:56Z"
    record_outcome = ssl.record_outcome
    commits = 0

    def fail_first_persist(
        db: Session,
        target: ssl.IssueTarget,
        expiry: datetime | None,
        error: str | None,
    ) -> bool:
        nonlocal commits
        saved = record_outcome(db, target, expiry, error)
        commits += 1
        if commits == 1:
            db.flush()
            raise OperationalError(None, None, RuntimeError("database busy"))
        return saved

    monkeypatch.setattr(ssl, "record_outcome", fail_first_persist)
    with browser:
        assert browser.portal is not None
        with browser.portal.wrap_async_context_manager(fake_agent.serve()):
            job = wait_for_job(
                browser, browser.post(issue_path, headers=ADMIN).json()["id"]
            )
            assert job["status"] == "failed"
            assert (
                job["error"] == "The agent could not issue or install the certificate."
            )
            site = browser.get(site_path, headers=ADMIN).json()
            assert site["ssl_enabled"] is False
            assert site["certificate"] == {
                "expires_at": None,
                "last_error": job["error"],
            }

            job = wait_for_job(
                browser, browser.post(issue_path, headers=ADMIN).json()["id"]
            )
            assert job["status"] == "ok"
            assert job["result"] == {"expires_at": "2099-06-15T12:34:56+00:00"}
            site = browser.get(site_path, headers=ADMIN).json()
            assert site["ssl_enabled"] is True
            assert site["certificate"] == {"expires_at": expires_at, "last_error": None}

            job = wait_for_job(
                browser, browser.post(issue_path, headers=ADMIN).json()["id"]
            )
            assert job["status"] == "failed"
            assert job["error"] == "The agent returned an invalid certificate response."
            site = browser.get(site_path, headers=ADMIN).json()
            assert site["ssl_enabled"] is True
            assert site["certificate"] == {
                "expires_at": expires_at,
                "last_error": job["error"],
            }

    assert commits == 4
    assert [call["op"] for call in fake_agent.calls] == [ssl.PREPARE, ssl.ISSUE] * 3 + [
        ssl.RECOVER
    ]
    for prepared, issued in zip(
        fake_agent.calls[:6:2], fake_agent.calls[1:6:2], strict=True
    ):
        assert prepared["params"] == issued["params"]
        assert issued["params"]["user"] == "tenant"
        assert issued["params"]["domain"] == "example.test"
    assert fake_agent.calls[5]["params"] == fake_agent.calls[6]["params"]
    with Session(app.state.db) as db:
        certificate = db.scalars(select(Certificate)).one()
        assert certificate.site_id == site_id
        assert certificate.expires_at == datetime(2099, 6, 15, 12, 34, 56)


def test_queued_issuance_does_not_run_against_a_changed_site(
    panel: Panel, fake_agent: FakeAgent, wait_for_job: WaitForJob
) -> None:
    app, browser, site_path, _, site_id = panel
    job_id = browser.post(f"{site_path}/ssl", headers=ADMIN).json()["id"]
    with Session(app.state.db) as db, db.begin():
        db.execute(
            update(Site).where(Site.id == site_id).values(domain="new.example.test")
        )
    with browser:
        job = wait_for_job(browser, job_id)
    assert job["status"] == "failed"
    assert job["error"] == "Site changed or was removed before issuance."
    assert fake_agent.calls == []
    assert browser.get(site_path, headers=ADMIN).json()["certificate"] is None


def test_suspended_account_cannot_request_or_receive_issuance(
    panel: Panel, fake_agent: FakeAgent, wait_for_job: WaitForJob
) -> None:
    app, browser, site_path, _, site_id = panel
    client = TestClient(app, base_url="https://panel.example.test")
    client_headers = {**ADMIN, "Cookie": f"{SESSION_COOKIE}=owner; {CSRF_COOKIE}=csrf"}
    client_path = f"/api/client/sites/{site_id}/ssl"
    queued = client.post(client_path, headers=client_headers)
    assert queued.status_code == 202
    with Session(app.state.db) as db, db.begin():
        db.execute(update(Account).values(status="suspended"))

    assert client.post(client_path, headers=client_headers).status_code == 404
    assert browser.post(f"{site_path}/ssl", headers=ADMIN).status_code == 404
    with browser:
        job = wait_for_job(browser, int(queued.json()["job_id"]))
    assert job["status"] == "failed"
    assert fake_agent.calls == []
    assert browser.get(site_path, headers=ADMIN).json()["certificate"] is None


def test_lost_preparation_reply_fails_job_and_allows_another_request(
    panel: Panel, fake_agent: FakeAgent, wait_for_job: WaitForJob
) -> None:
    _, browser, site_path, _, _ = panel
    issue_path = f"{site_path}/ssl"
    fake_agent.queue_response(b"")

    with browser:
        assert browser.portal is not None
        with browser.portal.wrap_async_context_manager(fake_agent.serve()):
            job = wait_for_job(
                browser, browser.post(issue_path, headers=ADMIN).json()["id"]
            )
            assert job["status"] == "failed"
            assert job["error"] == "Could not reach the agent."
            site = browser.get(site_path, headers=ADMIN).json()
            assert site["ssl_enabled"] is False
            assert site["certificate"] == {
                "expires_at": None,
                "last_error": job["error"],
            }
            assert [call["op"] for call in fake_agent.calls] == [ssl.PREPARE]

            fake_agent.queue_result(None)
            fake_agent.queue_result({"expires_at": "2099-06-15T12:34:56Z"})
            retry_id = browser.post(issue_path, headers=ADMIN).json()["id"]
            assert retry_id != job["id"]
            assert wait_for_job(browser, retry_id)["status"] == "ok"

    assert [call["op"] for call in fake_agent.calls] == [
        ssl.PREPARE,
        ssl.PREPARE,
        ssl.ISSUE,
    ]
    assert (
        fake_agent.calls[0]["params"]["attempt_id"]
        != fake_agent.calls[1]["params"]["attempt_id"]
    )


def test_shutdown_cancels_slow_issuance_and_restart_recovers_the_same_attempt(
    panel: Panel,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    wait_for_job: WaitForJob,
) -> None:
    app, browser, site_path, _, _ = panel
    issue_path = f"{site_path}/ssl"
    job_id = browser.post(issue_path, headers=ADMIN).json()["id"]
    monkeypatch.setattr(main, "JOB_SHUTDOWN_GRACE", 0.05)

    async def stop_during_issue() -> None:
        issued = asyncio.Event()

        async def hold_reply() -> None:
            issued.set()
            await asyncio.Event().wait()

        fake_agent.queue_result(None)
        fake_agent.queue_response(hold_reply())
        async with fake_agent.serve(), app.router.lifespan_context(app):
            await asyncio.wait_for(issued.wait(), timeout=30)

    asyncio.run(stop_during_issue())
    pending = browser.post(issue_path, headers=ADMIN).json()
    assert pending["id"] == job_id
    assert pending["status"] == "running"
    assert browser.get(site_path, headers=ADMIN).json()["certificate"] is None

    fake_agent.queue_result({"expires_at": "2099-06-15T12:34:56Z"})
    with browser:
        assert browser.portal is not None
        with browser.portal.wrap_async_context_manager(fake_agent.serve()):
            recovered = wait_for_job(browser, job_id)
            assert recovered["status"] == "ok"
            assert recovered["result"] == {"expires_at": "2099-06-15T12:34:56+00:00"}

    assert [call["op"] for call in fake_agent.calls] == [
        ssl.PREPARE,
        ssl.ISSUE,
        ssl.RECOVER,
    ]
    assert fake_agent.calls[1]["params"] == fake_agent.calls[2]["params"]


def test_restart_recovers_installed_certificate_without_reissuing(
    panel: Panel, fake_agent: FakeAgent, wait_for_job: WaitForJob
) -> None:
    app, browser, site_path, _, site_id = panel
    job_id = browser.post(f"{site_path}/ssl", headers=ADMIN).json()["id"]
    job = jobs.claim_next_job(app.state.db)
    assert job is not None and job.id == job_id
    fake_agent.queue_result(None)
    fake_agent.queue_result({"expires_at": "2099-06-15T12:34:56Z"})

    async def install_before_exit() -> None:
        async with fake_agent.serve():
            outcome = await ssl.issue(
                AgentClient(fake_agent.socket_path), app.state.db, job
            )
            assert outcome.result == {"expires_at": "2099-06-15T12:34:56+00:00"}
            # Simulate the API exiting before the completion transaction.

    asyncio.run(install_before_exit())
    assert browser.get(site_path, headers=ADMIN).json()["certificate"] is None
    assert browser.post(f"{site_path}/ssl", headers=ADMIN).json()["id"] == job_id
    fake_agent.queue_result({"expires_at": "2099-06-15T12:34:56Z"})

    with browser:
        assert browser.portal is not None
        with browser.portal.wrap_async_context_manager(fake_agent.serve()):
            recovered = wait_for_job(browser, job_id)
            assert recovered["status"] == "ok"
            assert recovered["result"] == {"expires_at": "2099-06-15T12:34:56+00:00"}
            assert recovered["error"] is None

    assert [call["op"] for call in fake_agent.calls] == [
        ssl.PREPARE,
        ssl.ISSUE,
        ssl.RECOVER,
    ]
    assert fake_agent.calls[-2]["params"] == fake_agent.calls[-1]["params"]
    with Session(app.state.db) as db:
        assert db.get_one(Site, site_id).ssl_enabled is True
        certificate = db.scalars(select(Certificate)).one()
        assert certificate.expires_at == datetime(2099, 6, 15, 12, 34, 56)
        assert certificate.last_error is None
        assert db.scalars(
            select(AuditLog.action)
            .where(AuditLog.target == f"job:{job_id}")
            .order_by(AuditLog.id)
        ).all() == ["job.enqueue", "job.start", "job.ok"]


@pytest.mark.parametrize("installed", [False, True])
def test_lost_issuance_reply_stays_deduplicated_until_agent_confirms(
    panel: Panel,
    fake_agent: FakeAgent,
    installed: bool,
    monkeypatch: pytest.MonkeyPatch,
    wait_for_job: WaitForJob,
) -> None:
    app, browser, site_path, _, _ = panel
    probed = asyncio.Event()
    confirmed = asyncio.Event()
    recover = ssl.recover

    async def recover_after_confirmation(
        agent: AgentClient, engine: Engine, job: Job
    ) -> jobs.JobOutcome | None:
        if probed.is_set():
            await confirmed.wait()
            return await recover(agent, engine, job)
        outcome = await recover(agent, engine, job)
        assert outcome is None
        probed.set()
        return outcome

    monkeypatch.setattr(ssl, "recover", recover_after_confirmation)
    fake_agent.queue_result(None)
    fake_agent.queue_response(b"")
    fake_agent.queue_error("conflict", "order still in progress")
    fake_agent.queue_result(
        {"expires_at": "2099-06-15T12:34:56Z" if installed else None}
    )
    with browser:
        assert browser.portal is not None
        with browser.portal.wrap_async_context_manager(fake_agent.serve()):
            try:
                job_id = browser.post(f"{site_path}/ssl", headers=ADMIN).json()["id"]
                browser.portal.call(asyncio.wait_for, probed.wait(), 30)
                pending = browser.post(f"{site_path}/ssl", headers=ADMIN).json()
                assert pending["id"] == job_id
                assert pending["status"] == "running"
                assert (
                    browser.get(site_path, headers=ADMIN).json()["certificate"] is None
                )
            finally:
                browser.portal.call(confirmed.set)
            result = wait_for_job(browser, job_id)
            assert result["status"] == ("ok" if installed else "failed")
            assert result["error"] == (
                None if installed else "Could not reach the agent."
            )

    assert [call["op"] for call in fake_agent.calls] == [
        ssl.PREPARE,
        ssl.ISSUE,
        ssl.RECOVER,
        ssl.RECOVER,
    ]
    with Session(app.state.db) as db:
        assert db.scalars(select(Job.id)).all() == [job_id]


@pytest.mark.parametrize(
    ("code", "error"),
    [
        ("validation", "The agent rejected the site configuration."),
        ("not_found", "The agent could not find the site or account."),
    ],
)
def test_definitive_recovery_rejection_fails_job_and_allows_another_request(
    panel: Panel, fake_agent: FakeAgent, code: str, error: str, wait_for_job: WaitForJob
) -> None:
    app, browser, site_path, _, _ = panel
    issue_path = f"{site_path}/ssl"
    job_id = browser.post(issue_path, headers=ADMIN).json()["id"]
    interrupted = jobs.claim_next_job(app.state.db)
    assert interrupted is not None and interrupted.id == job_id
    fake_agent.queue_error(code, "private diagnostic")

    with browser:
        assert browser.portal is not None
        with browser.portal.wrap_async_context_manager(fake_agent.serve()):
            job = wait_for_job(browser, job_id)
            assert job["status"] == "failed"
            assert job["error"] == error
            site = browser.get(site_path, headers=ADMIN).json()
            assert site["ssl_enabled"] is False
            assert site["certificate"] == {"expires_at": None, "last_error": error}
            assert [call["op"] for call in fake_agent.calls] == [ssl.RECOVER]

            fake_agent.queue_result(None)
            fake_agent.queue_result({"expires_at": "2099-06-15T12:34:56Z"})
            retry_id = browser.post(issue_path, headers=ADMIN).json()["id"]
            assert retry_id != job_id
            assert wait_for_job(browser, retry_id)["status"] == "ok"

    assert [call["op"] for call in fake_agent.calls] == [
        ssl.RECOVER,
        ssl.PREPARE,
        ssl.ISSUE,
    ]
    assert (
        fake_agent.calls[0]["params"]["attempt_id"]
        != fake_agent.calls[1]["params"]["attempt_id"]
    )


@pytest.mark.parametrize(
    ("installed_at", "status"),
    [("2025-01-02T00:00:00Z", "ok"), ("2024-12-31T00:00:00Z", "failed")],
)
def test_restart_checks_certificate_age_for_a_job_without_an_attempt_id(
    panel: Panel,
    fake_agent: FakeAgent,
    installed_at: str,
    status: str,
    wait_for_job: WaitForJob,
) -> None:
    app, browser, site_path, _, site_id = panel
    with Session(app.state.db) as db, db.begin():
        target = ssl.find_target(db, site_id)
        assert target is not None
        job = Job(
            kind=ssl.ISSUE,
            status="running",
            params=target.model_dump(mode="json"),
            created_at=datetime(2025, 1, 1),
        )
        db.add(job)
        db.flush()
        job_id = job.id
    fake_agent.queue_result(
        {"expires_at": "2099-06-15T12:34:56Z", "installed_at": installed_at}
    )

    with browser:
        assert browser.portal is not None
        with browser.portal.wrap_async_context_manager(fake_agent.serve()):
            assert wait_for_job(browser, job_id)["status"] == status

    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        (ssl.RECOVER, {"user": "tenant", "domain": "example.test"})
    ]
    assert browser.get(site_path, headers=ADMIN).json()["ssl_enabled"] == (
        status == "ok"
    )
