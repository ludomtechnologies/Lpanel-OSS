import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from time import monotonic, sleep

import pytest
from alembic import command
from fastapi.testclient import TestClient
from pydantic import JsonValue
from sqlalchemy import Engine, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import create_db_engine, db_path, migrate, migration_config
from lpanel.main import create_app
from lpanel.models import Account, AuditLog, Job, Plan, Site, User
from lpanel.models import Session as LoginSession
from lpanel.routers.admin import pagination
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, jobs, wordpress


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    config = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
    )
    migrate(config.db_url)
    monkeypatch.setattr(jobs, "POLL_INTERVAL", 0.01)
    return config


def test_idle_job_poll_works_while_another_connection_holds_the_write_lock(
    settings: Settings,
) -> None:
    engine = create_db_engine(settings.db_url)
    with (
        engine.connect().execution_options(sqlite_begin_immediate=True) as connection,
        connection.begin(),
    ):
        assert jobs.claim_next_job(engine) is None


def test_job_outcome_is_retried_during_shutdown(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        job_id = jobs.enqueue(db, "test.run", {}).id
    finish = jobs.finish_job
    attempts = 0

    def busy_once(engine: Engine, job_id: int, outcome: jobs.JobOutcome) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise OperationalError(None, None, RuntimeError("database busy"))
        finish(engine, job_id, outcome)

    monkeypatch.setattr(jobs, "finish_job", busy_once)

    async def exercise() -> None:
        stop = asyncio.Event()

        async def handler(job: Job) -> jobs.JobResult:
            stop.set()
            return {"finished": True}

        async with asyncio.timeout(2):
            await jobs.run_worker(
                engine, db_path(settings.db_url), {"test.run": handler}, stop
            )

    asyncio.run(exercise())
    assert attempts == 2
    with Session(engine) as db:
        assert db.get_one(Job, job_id).result == {"finished": True}


@pytest.mark.parametrize("failure", ["exception", "cancelled", "self_cancelled"])
def test_lifespan_runs_persisted_jobs_serially(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine, expire_on_commit=False) as db, db.begin():
        interrupted = Job(kind="test.run", params={}, status="running")
        db.add(interrupted)
        first = jobs.enqueue(db, "test.run", {"secret": "internal"})
        second = jobs.enqueue(db, "test.run", {})
        unsupported = jobs.enqueue(db, "test.unregistered", {})
        last = jobs.enqueue(db, "test.run", {})

    release_first = Event()
    first_started = Event()
    ran: list[int] = []
    finish_attempts: list[int] = []
    finish_job = jobs.finish_job

    def fail_first_finish(
        engine: Engine, job_id: int, outcome: jobs.JobOutcome
    ) -> None:
        finish_attempts.append(job_id)
        if len(finish_attempts) == 1:
            raise OperationalError(None, None, RuntimeError("database busy"))
        finish_job(engine, job_id, outcome)

    monkeypatch.setattr(jobs, "finish_job", fail_first_finish)

    async def run(job: Job) -> jobs.JobResult:
        ran.append(job.id)
        if job.id == first.id:
            first_started.set()
            assert await asyncio.to_thread(release_first.wait, 5)
            if failure == "cancelled":
                raise asyncio.CancelledError(job.params["secret"])
            if failure == "self_cancelled":
                task = asyncio.current_task()
                assert task is not None
                task.cancel(job.params["secret"])
                await asyncio.sleep(0)
                return None
            raise ValueError(job.params["secret"])
        return {"processed": job.id}

    with TestClient(create_app(settings, job_handlers={"test.run": run})):
        try:
            assert first_started.wait(5)
            assert ran == [first.id]
            with Session(engine) as db:
                assert db.get(Job, first.id).status == "running"
                assert db.get(Job, second.id).status == "queued"
                assert db.get(Job, interrupted.id).status == "failed"
        finally:
            release_first.set()

        deadline = monotonic() + 5
        while monotonic() < deadline:
            with Session(engine) as db:
                if db.get(Job, last.id).status == "ok":
                    break
            sleep(0.01)
        else:
            pytest.fail("The worker did not finish the queue.")

    assert ran == [first.id, second.id, last.id]
    assert finish_attempts == [first.id, first.id, second.id, unsupported.id, last.id]
    with Session(engine) as db:
        stored = {job.id: job for job in db.scalars(select(Job))}
        assert stored[interrupted.id].error == "Job interrupted by an API restart."
        assert stored[first.id].status == "failed"
        assert stored[first.id].error == "Job execution failed."
        assert stored[first.id].result is None
        assert stored[second.id].status == "ok"
        assert stored[second.id].result == {"processed": second.id}
        assert stored[unsupported.id].error == "Unsupported job kind."
        assert all(job.finished_at is not None for job in stored.values())
        actions = db.scalars(
            select(AuditLog.action)
            .where(AuditLog.target == f"job:{first.id}")
            .order_by(AuditLog.id)
        ).all()
        assert actions == ["job.enqueue", "job.start", "job.failed"]


def test_worker_cancellation_propagates_when_handler_suppresses_it(
    settings: Settings,
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        first_id = jobs.enqueue(db, "test.run", {}).id
        second_id = jobs.enqueue(db, "test.run", {}).id

    async def cancel_worker() -> None:
        stop = asyncio.Event()
        started = asyncio.Event()
        cleaned_up = asyncio.Event()

        async def run(job: Job) -> jobs.JobResult:
            if job.id == second_id:
                stop.set()
                return None
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cleaned_up.set()
            return {"processed": job.id}

        worker = asyncio.create_task(
            jobs.run_worker(engine, db_path(settings.db_url), {"test.run": run}, stop)
        )
        await asyncio.wait_for(started.wait(), timeout=5)
        worker.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(worker, timeout=5)
        assert cleaned_up.is_set()

    asyncio.run(cancel_worker())
    with Session(engine) as db:
        assert db.get(Job, first_id).status == "running"
        assert db.get(Job, second_id).status == "queued"


def test_cancelled_claim_holds_worker_lock_until_recovery_is_safe(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = create_db_engine(settings.db_url)
    database_path = db_path(settings.db_url)
    with Session(engine) as db, db.begin():
        interrupted_id = jobs.enqueue(db, "test.run", {}).id
        next_id = jobs.enqueue(db, "test.run", {}).id

    claim_next_job = jobs.claim_next_job

    async def cancel_during_claim() -> None:
        loop = asyncio.get_running_loop()
        claim_started = asyncio.Event()
        release_claim = Event()
        stop = asyncio.Event()
        ran: list[int] = []

        def pause_claim(engine: Engine) -> Job | None:
            loop.call_soon_threadsafe(claim_started.set)
            assert release_claim.wait(5)
            return claim_next_job(engine)

        async def run(job: Job) -> jobs.JobResult:
            ran.append(job.id)
            stop.set()
            return None

        handlers = {"test.run": run}
        monkeypatch.setattr(jobs, "claim_next_job", pause_claim)
        worker = asyncio.create_task(
            jobs.run_worker(engine, database_path, handlers, stop)
        )
        try:
            await asyncio.wait_for(claim_started.wait(), timeout=5)
            worker.cancel()
            await asyncio.sleep(0)
            worker.cancel()
            await asyncio.sleep(0)
            lock_path = database_path.with_suffix(".db.jobs")
            with lock_path.open("rb") as lock, pytest.raises(BlockingIOError):
                jobs.fcntl.flock(lock.fileno(), jobs.fcntl.LOCK_EX | jobs.fcntl.LOCK_NB)
        finally:
            release_claim.set()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(worker, timeout=5)

        await asyncio.wait_for(
            jobs.run_worker(engine, database_path, handlers, stop), timeout=5
        )
        assert ran == [next_id]

    asyncio.run(cancel_during_claim())
    with Session(engine) as db:
        interrupted = db.get(Job, interrupted_id)
        assert interrupted.status == "failed"
        assert interrupted.error == "Job interrupted by an API restart."
        assert db.get(Job, next_id).status == "ok"


def test_overlapping_lifespans_share_one_worker(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        first_id = jobs.enqueue(db, "test.run", {}).id
        second_id = jobs.enqueue(db, "test.run", {}).id

    first_started = Event()
    release_first = Event()
    second_worker_blocked = Event()
    flock = jobs.fcntl.flock

    def observe_lock(fd: int, operation: int) -> None:
        try:
            flock(fd, operation)
        except BlockingIOError:
            second_worker_blocked.set()
            raise

    monkeypatch.setattr(jobs.fcntl, "flock", observe_lock)

    async def run(job: Job) -> jobs.JobResult:
        if job.id == first_id:
            first_started.set()
            assert await asyncio.to_thread(release_first.wait, 5)
        return None

    handlers = {"test.run": run}
    with TestClient(create_app(settings, job_handlers=handlers)):
        try:
            assert first_started.wait(5)
            with TestClient(create_app(settings, job_handlers=handlers)):
                assert second_worker_blocked.wait(5)
                with Session(engine) as db:
                    assert db.get(Job, first_id).status == "running"
                    assert db.get(Job, second_id).status == "queued"
        finally:
            release_first.set()

    # Shutdown waits for the active job and persists its result.
    with Session(engine) as db:
        assert db.get(Job, first_id).status == "ok"


def test_job_status_requires_role_host_and_account_ownership(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        admin = User(username="admin", password_hash="unused", role="admin", name="A")
        owner = User(
            email="owner@example.test", password_hash="unused", role="client", name="B"
        )
        other = User(
            email="other@example.test", password_hash="unused", role="client", name="C"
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
        db.add_all([admin, owner, other, plan])
        db.flush()
        account = Account(owner_user_id=owner.id, plan_id=plan.id, username="tenant")
        db.add(account)
        db.flush()
        for user, token in [(admin, "admin"), (owner, "owner"), (other, "other")]:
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
        job = jobs.enqueue(
            db,
            "test.run",
            {"secret": "private"},
            account_id=account.id,
            user_id=owner.id,
            ip="192.0.2.1",
        )
        job_id, account_id = job.id, account.id
        unscoped_id = jobs.enqueue(db, "test.run", {}).id
        full_width_id = 2**63 - 1
        db.add(Job(id=full_width_id, kind="test.run", params={"secret": "private"}))

    app = create_app(settings)
    admin_browser = TestClient(app, base_url=f"https://{settings.admin_domain}")
    client_browser = TestClient(app, base_url=f"https://{settings.panel_domain}")
    admin_path = f"/api/admin/jobs/{job_id}"
    client_path = f"/api/client/jobs/{job_id}"

    def headers(token: str) -> dict[str, str]:
        return {"Cookie": f"{SESSION_COOKIE}={token}"}

    for path in ("/api/admin/clients", "/api/admin/audit-log", "/api/admin/jobs"):
        assert admin_browser.get(path).status_code == 401
        assert admin_browser.get(path, headers=headers("owner")).status_code == 401
        assert client_browser.get(path, headers=headers("admin")).status_code == 403

    clients = admin_browser.get("/api/admin/clients", headers=headers("admin"))
    assert clients.status_code == 200
    assert {item["email"] for item in clients.json()["items"]} == {
        "owner@example.test",
        "other@example.test",
    }
    assert "password_hash" not in clients.text
    audit = admin_browser.get("/api/admin/audit-log", headers=headers("admin"))
    assert audit.status_code == 200
    assert {item["target"] for item in audit.json()["items"]} == {
        f"job:{job_id}",
        f"job:{unscoped_id}",
    }

    queue = admin_browser.get("/api/admin/jobs", headers=headers("admin"))
    assert queue.status_code == 200
    assert queue.headers["cache-control"] == "no-store"
    assert queue.json()["items"][0]["id"] == str(full_width_id)
    assert "private" not in queue.text
    assert {item["id"] for item in queue.json()["items"]} == {
        str(full_width_id),
        str(unscoped_id),
        str(job_id),
    }
    monkeypatch.setattr("lpanel.routers.admin.pagination.PAGE_SIZE", 1)
    first = admin_browser.get("/api/admin/jobs", headers=headers("admin")).json()
    assert [item["id"] for item in first["items"]] == [str(full_width_id)]
    assert first["next_before_id"] == str(full_width_id)
    # A deletion before the next request must not move the cursor past a job.
    with Session(engine) as db, db.begin():
        db.delete(db.get_one(Job, full_width_id))
    remaining = admin_browser.get(
        "/api/admin/jobs",
        params={"before_id": first["next_before_id"]},
        headers=headers("admin"),
    )
    assert [item["id"] for item in remaining.json()["items"]] == [
        str(unscoped_id),
    ]
    assert remaining.json()["next_before_id"] == str(unscoped_id)
    with Session(engine) as db, db.begin():
        db.add(Job(id=full_width_id, kind="test.run", params={}))
    monkeypatch.setattr(pagination, "PAGE_SIZE", 2)
    listing = "/api/admin/jobs"
    first_page = admin_browser.get(listing, headers=headers("admin")).json()
    assert first_page["next_cursor"] == str(unscoped_id)
    with Session(engine) as db, db.begin():
        db.add(Job(id=full_width_id - 1, kind="test.run", params={}))
    second_page = admin_browser.get(
        listing,
        params={"before_id": first_page["next_cursor"]},
        headers=headers("admin"),
    ).json()
    assert [item["id"] for item in second_page["items"]] == [str(job_id)]
    assert second_page["next_cursor"] is None
    for invalid in ("", "0001", "bogus", str(full_width_id + 1)):
        assert (
            admin_browser.get(
                listing, params={"before_id": invalid}, headers=headers("admin")
            ).status_code
            == 422
        )

    assert admin_browser.get(admin_path).status_code == 401
    assert client_browser.get(client_path).status_code == 401
    assert client_browser.get(admin_path, headers=headers("admin")).status_code == 403
    assert admin_browser.get(client_path, headers=headers("admin")).status_code == 403

    admin_response = admin_browser.get(admin_path, headers=headers("admin"))
    owner_response = client_browser.get(client_path, headers=headers("owner"))
    assert admin_response.status_code == owner_response.status_code == 200
    assert admin_response.json() == owner_response.json()
    assert owner_response.json()["status"] == "queued"
    assert "params" not in owner_response.json()
    assert "private" not in owner_response.text
    assert owner_response.headers["cache-control"] == "no-store"

    missing = client_browser.get("/api/client/jobs/1234", headers=headers("owner"))
    for response in [
        client_browser.get(client_path, headers=headers("other")),
        client_browser.get(f"/api/client/jobs/{unscoped_id}", headers=headers("owner")),
        admin_browser.get("/api/admin/jobs/1234", headers=headers("admin")),
    ]:
        assert response.status_code == missing.status_code == 404
        assert response.json() == missing.json()
    assert (
        admin_browser.get(
            f"/api/admin/jobs/{unscoped_id}", headers=headers("admin")
        ).status_code
        == 200
    )

    with Session(engine) as db, db.begin():
        entry = db.scalars(
            select(AuditLog).where(AuditLog.target == f"job:{job_id}")
        ).one()
        assert (entry.action, entry.ip, entry.details) == (
            "job.enqueue",
            "192.0.2.1",
            {},
        )
        assert entry.user_id == db.scalar(
            select(User.id).where(User.email == "owner@example.test")
        )
        db.delete(db.get(Account, account_id))
    assert client_browser.get(client_path, headers=headers("owner")).status_code == 404
    assert admin_browser.get(admin_path, headers=headers("admin")).status_code == 200


def test_wordpress_jobs_require_ownership_csrf_and_per_client_admission(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        users = [
            User(email=email, password_hash="unused", role="client", name=name)
            for email, name in [
                ("owner@example.test", "Owner"),
                ("other@example.test", "Other"),
            ]
        ]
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
        db.add_all([*users, plan])
        db.flush()
        for user, token in zip(users, ("owner", "other"), strict=True):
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
        accounts = [
            Account(owner_user_id=owner.id, plan_id=plan.id, username=name)
            for owner, name in zip(
                (users[0], users[0], users[1]),
                ("tenant", "sameowner", "othertenant"),
                strict=True,
            )
        ]
        db.add_all(accounts)
        db.flush()
        sites = [
            Site(account_id=account.id, domain=domain, php_version="8.3")
            for account, domain in zip(
                accounts,
                ("customer.example.net", "same.example.net", "other.example.net"),
                strict=True,
            )
        ]
        db.add_all(sites)
        db.flush()
        site_id, same_site_id, other_site_id = (site.id for site in sites)
        owner_id, other_id = (user.id for user in users)

    calls = []
    first_started = Event()
    finish_jobs = Event()
    other_started = Event()

    async def agent_call(
        _agent: AgentClient, op: str, params: dict[str, JsonValue]
    ) -> JsonValue:
        if op == "guard.audit":
            return {"event": None}
        calls.append((op, params))
        identity = params["site_id"]
        assert isinstance(identity, dict)
        if op == wordpress.UPDATE:
            if identity["user"] == "tenant":
                first_started.set()
            else:
                other_started.set()
        assert await asyncio.to_thread(finish_jobs.wait, 5)
        return {"accepted": True}

    monkeypatch.setattr(AgentClient, "call", agent_call)
    app = create_app(settings)
    url = f"/api/client/sites/{site_id}/wordpress"

    def headers(token: str) -> dict[str, str]:
        return {
            "Cookie": f"{SESSION_COOKIE}={token}; {CSRF_COOKIE}=csrf",
            CSRF_HEADER: "csrf",
        }

    with TestClient(app, base_url=f"https://{settings.panel_domain}") as client:
        assert (
            client.post(f"{url}/update", json={}, headers=headers("other")).status_code
            == 404
        )
        assert (
            client.put(
                f"{url}/schedule", json={"schedule": None}, headers=headers("other")
            ).status_code
            == 404
        )
        no_csrf = {"Cookie": headers("owner")["Cookie"]}
        assert client.post(f"{url}/update", json={}, headers=no_csrf).status_code == 403
        assert (
            client.put(
                f"{url}/schedule", json={"schedule": "daily"}, headers=no_csrf
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"{url}/update", json={"path": "/../other"}, headers=headers("owner")
            ).status_code
            == 422
        )
        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                requests = [
                    pool.submit(
                        client.post, f"{url}/update", json={}, headers=headers("owner")
                    )
                    for _ in range(4)
                ]
                updates = [request.result(timeout=5) for request in requests]
            assert all(update.status_code == 202 for update in updates)
            assert len({update.json()["id"] for update in updates}) == 1
            manual = updates[0]
            assert first_started.wait(5)
            running = client.post(f"{url}/update", json={}, headers=headers("owner"))
            assert running.status_code == 202
            assert running.json()["id"] == manual.json()["id"]
            assert running.json()["status"] == "running"
            assert (
                client.post(
                    f"{url}/update", json={"path": "/blog"}, headers=headers("owner")
                ).status_code
                == 429
            )
            assert (
                client.post(
                    f"/api/client/sites/{same_site_id}/wordpress/update",
                    json={},
                    headers=headers("owner"),
                ).status_code
                == 429
            )
            scheduled = client.put(
                f"{url}/schedule",
                json={"path": "/blog", "schedule": "weekly"},
                headers=headers("owner"),
            )
            assert scheduled.status_code == 202
            same_schedule = client.put(
                f"{url}/schedule",
                json={"path": "/blog", "schedule": "weekly"},
                headers=headers("owner"),
            )
            assert same_schedule.status_code == 202
            assert same_schedule.json()["id"] == scheduled.json()["id"]
            assert (
                client.put(
                    f"{url}/schedule",
                    json={"path": "/blog", "schedule": "daily"},
                    headers=headers("owner"),
                ).status_code
                == 429
            )
            other_url = f"/api/client/sites/{other_site_id}/wordpress/update"
            other = client.post(other_url, json={}, headers=headers("other"))
            assert other.status_code == 202
            duplicate = client.post(other_url, json={}, headers=headers("other"))
            assert duplicate.status_code == 202
            assert duplicate.json()["id"] == other.json()["id"]
            assert other_started.wait(5)
        finally:
            finish_jobs.set()
        for response, token in (
            (manual, "owner"),
            (scheduled, "owner"),
            (other, "other"),
        ):
            job_path = f"/api/client/jobs/{response.json()['id']}"
            deadline = monotonic() + 5
            while monotonic() < deadline:
                if (
                    client.get(job_path, headers=headers(token)).json()["status"]
                    == "ok"
                ):
                    break
                sleep(0.01)
            else:
                pytest.fail("The WordPress job did not finish.")

    identity = {"user": "tenant", "domain": "customer.example.net"}
    expected = [
        (wordpress.UPDATE, {"site_id": identity, "path": "/", "app": "wordpress"}),
        (
            wordpress.SET_SCHEDULE,
            {"site_id": identity, "path": "/blog", "schedule": "weekly"},
        ),
        (
            wordpress.UPDATE,
            {
                "site_id": {"user": "othertenant", "domain": "other.example.net"},
                "path": "/",
                "app": "wordpress",
            },
        ),
    ]
    assert len(calls) == len(expected)
    assert all(call in calls for call in expected)
    with Session(engine) as db:
        entries = db.scalars(
            select(AuditLog).where(AuditLog.action == "job.enqueue")
        ).all()
        assert [entry.user_id for entry in entries] == [owner_id, owner_id, other_id]


def test_enqueue_rolls_back_if_audit_fails(settings: Settings) -> None:
    engine = create_db_engine(settings.db_url)
    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER reject_job_audit BEFORE INSERT ON audit_log
            WHEN NEW.action = 'job.enqueue'
            BEGIN SELECT RAISE(ABORT, 'audit insert failed'); END
        """)

    with pytest.raises(IntegrityError), Session(engine) as db, db.begin():
        jobs.enqueue(db, "test.run", {})
    with Session(engine) as db:
        assert db.scalar(select(Job)) is None


def test_migration_preserves_jobs_from_before_account_scoping(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'previous.db'}"
    engine = create_db_engine(db_url, mode="rwc")
    config = migration_config()
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0002")
        connection.exec_driver_sql(
            "INSERT INTO jobs (kind, params) VALUES ('old', '{}')"
        )

    migrate(db_url)
    with Session(engine) as db:
        job = db.scalars(select(Job)).one()
        assert (job.kind, job.status, job.account_id) == ("old", "queued", None)

    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0002")
        assert connection.exec_driver_sql("SELECT kind, status FROM jobs").one() == (
            "old",
            "queued",
        )


def test_wordpress_updates_leave_capacity_for_the_general_queue(
    settings: Settings,
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine, expire_on_commit=False) as db, db.begin():
        updates = [jobs.enqueue(db, wordpress.UPDATE, {}) for _ in range(6)]
        generic = jobs.enqueue(db, "test.run", {})
        schedule = jobs.enqueue(db, wordpress.SET_SCHEDULE, {})

    started = Event()
    release = Event()
    running: list[int] = []

    async def slow_update(job: Job) -> jobs.JobResult:
        running.append(job.id)
        if len(running) == 4:
            started.set()
        assert await asyncio.to_thread(release.wait, 5)
        return None

    async def immediate(_job: Job) -> jobs.JobResult:
        return None

    handlers = {
        wordpress.UPDATE: slow_update,
        "test.run": immediate,
        wordpress.SET_SCHEDULE: immediate,
    }
    with TestClient(create_app(settings, job_handlers=handlers)):
        try:
            assert started.wait(5)
            deadline = monotonic() + 5
            while monotonic() < deadline:
                with Session(engine) as db:
                    if all(
                        db.get(Job, job.id).status == "ok"
                        for job in (generic, schedule)
                    ):
                        assert [db.get(Job, job.id).status for job in updates] == [
                            "running",
                            "running",
                            "running",
                            "running",
                            "queued",
                            "queued",
                        ]
                        break
                sleep(0.01)
            else:
                pytest.fail("The general queue stalled behind WordPress updates.")
        finally:
            release.set()
