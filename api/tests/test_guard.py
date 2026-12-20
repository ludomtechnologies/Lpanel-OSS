import asyncio
from collections.abc import Iterator
from contextlib import AsyncExitStack, contextmanager
from datetime import timedelta
from threading import get_ident

from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from pydantic import BaseModel, ConfigDict
from pytest import MonkeyPatch, mark, raises
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as client_app

from lpanel.agent import AgentClient, AgentConflictError, AgentInternalError
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    AuditLog,
    GuardAlert,
    Job,
    NotificationDelivery,
    Setting,
    User,
)
from lpanel.routers import guard as guard_routes
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import guard
from lpanel.services import notification_worker as worker
from lpanel.services import notifications as bus
from lpanel.services.auth import utcnow

app = client_app

ADMIN = "https://admin.example.test"
FINDING_ID = "a" * 32
FINDING_PATH = "/home/alice/public/inert<&>.php"
INCARNATION = "c" * 32


def page(status: str = "quarantined") -> dict:
    return {
        "items": [
            {
                "id": FINDING_ID,
                "account": "alice",
                "path": FINDING_PATH,
                "uid": 1011,
                "gid": 1011,
                "mode": "0644",
                "size": 64,
                "sha256": "b" * 64,
                "detections": [{"rule": "yara:inert_test", "severity": "high"}],
                "severity": "high",
                "detected_at": 1234567890,
                "status": status,
            }
        ],
        "next_before": None,
        "allow_list": [],
    }


def test_guard_rejects_wrong_host_role_csrf_and_cross_account(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    assert alice.get("/api/admin/guard/accounts").status_code == 403
    assert admin.get("/api/client/guard/accounts").status_code == 403
    assert alice.get("/api/client/guard/accounts").json()["items"] == [
        {"id": "1", "username": "alice"}
    ]
    assert admin.get("/api/admin/guard/accounts").json()["items"] == [
        {"id": "1", "username": "alice"},
        {"id": "2", "username": "bob"},
    ]
    assert alice.get("/api/client/guard/accounts/2/findings").status_code == 404
    assert alice.post("/api/client/guard/accounts/2/scan").status_code == 404
    assert (
        alice.post(
            "/api/client/guard/accounts/2/actions",
            json={"id": FINDING_ID, "action": "restore"},
        ).status_code
        == 404
    )
    assert (
        alice.post(
            "/api/client/guard/accounts/1/scan", headers={CSRF_HEADER: "wrong"}
        ).status_code
        == 403
    )
    assert not fake_agent.calls
    with Session(app.state.db) as db:
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action.like("guard.%"))) is None
        )


def test_guard_lists_own_findings_and_audits_restore(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        transport = ASGITransport(app=app)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers()
            ) as client,
        ):
            fake_agent.queue_result(page())
            response = await client.get("/api/client/guard/accounts/1/findings")
            assert response.status_code == 200, response.text
            assert response.json()["items"][0]["path"] == FINDING_PATH
            assert response.headers["cache-control"] == "no-store"
            fake_agent.queue_error("conflict", "The re-scan found a match.")
            action = {"id": FINDING_ID, "action": "restore"}
            response = await client.post(
                "/api/client/guard/accounts/1/actions", json=action
            )
            assert response.status_code == 409
            fake_agent.queue_result({**page()["items"][0], "status": "restored"})
            response = await client.post(
                "/api/client/guard/accounts/1/actions", json=action
            )
            assert response.status_code == 204
            response = await client.post(
                "/api/client/guard/accounts/1/actions",
                json={**action, "path": "/home/bob"},
            )
            assert response.status_code == 422

    asyncio.run(exercise())
    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("guard.list", {"user": "alice", "account_id": 1, "before": None}),
        ("guard.restore", {"user": "alice", "account_id": 1, "id": FINDING_ID}),
        ("guard.restore", {"user": "alice", "account_id": 1, "id": FINDING_ID}),
    ]
    with Session(app.state.db) as db:
        entries = db.scalars(
            select(AuditLog)
            .where(AuditLog.action.like("guard.restore%"))
            .order_by(AuditLog.id)
        ).all()
        assert [row.action for row in entries] == [
            "guard.restore.requested",
            "guard.restore.requested",
            "guard.restore",
        ]
        assert all(row.user_id == 1 for row in entries)
        assert [row.details for row in entries] == [
            {"account_id": 1},
            {"account_id": 1},
            {
                "account_id": 1,
                "account": "alice",
                "path": FINDING_PATH,
                "status": "restored",
            },
        ]


def test_guard_http_limits_isolate_clients_and_reserve_admin_remediation(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, db.begin():
        db.add(Account(id=3, owner_user_id=1, plan_id=1, username="alice2"))

    async def exercise() -> None:
        entered = asyncio.Event()
        release = asyncio.Event()

        async def delayed_page() -> dict:
            entered.set()
            await release.wait()
            return {"ok": True, "result": page()}

        url = "/api/client/guard/accounts/1"
        action = {"id": FINDING_ID, "action": "restore"}
        transport = ASGITransport(app=app)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers()
            ) as alice,
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("bob")
            ) as bob,
            AsyncClient(
                transport=transport, base_url=ADMIN, headers=headers("admin")
            ) as admin,
        ):
            fake_agent.queue_response(delayed_page())
            pending = asyncio.create_task(alice.get(f"{url}/findings"))
            try:
                await asyncio.wait_for(entered.wait(), 5)
                response = await alice.get(f"{url}/findings")
                assert response.status_code == 503
                assert response.headers["retry-after"] == "1"
                assert (
                    await alice.post(f"{url}/actions", json=action)
                ).status_code == 503
                assert (
                    await alice.get("/api/client/guard/accounts/3/findings")
                ).status_code == 503
                assert len(fake_agent.calls) == 1
                fake_agent.queue_result({**page(), "items": []})
                assert (
                    await bob.get("/api/client/guard/accounts/2/findings")
                ).status_code == 200
                async with AsyncExitStack() as stack:
                    limits = app.state.guard_request_limits
                    for tenant in range(100, 100 + guard.HTTP_RPC_LIMIT - 1):
                        await stack.enter_async_context(limits.slot(tenant))
                    assert (
                        await bob.get("/api/client/guard/accounts/2/findings")
                    ).status_code == 503
                    fake_agent.queue_result(
                        {**page()["items"][0], "status": "restored"}
                    )
                    response = await admin.post(
                        "/api/admin/guard/accounts/1/actions", json=action
                    )
                    assert response.status_code == 204, response.text
            finally:
                release.set()
                response = await pending
            assert response.status_code == 200
            fake_agent.queue_result(page())
            assert (await alice.get(f"{url}/findings")).status_code == 200

    asyncio.run(exercise())


def test_guard_recovery_is_admin_only_and_audits_the_recovered_path(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    recovered = (
        "/home/alice/.lpanel-guard-recovery-0123456789abcdef0123456789abcdef/entry"
    )

    async def exercise() -> None:
        transport = ASGITransport(app=app)
        action = {"id": FINDING_ID, "action": "recover"}
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers()
            ) as alice,
            AsyncClient(
                transport=transport, base_url=ADMIN, headers=headers("admin")
            ) as admin,
        ):
            response = await alice.post(
                "/api/client/guard/accounts/1/actions", json=action
            )
            assert response.status_code == 403
            assert not fake_agent.calls
            fake_agent.queue_result(
                {
                    **page()["items"][0],
                    "status": "recovered",
                    "recovered_path": recovered,
                }
            )
            response = await admin.post(
                "/api/admin/guard/accounts/1/actions", json=action
            )
            assert response.status_code == 204, response.text
            assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
                ("guard.recover", {"user": "alice", "account_id": 1, "id": FINDING_ID})
            ]

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        rows = db.scalars(
            select(AuditLog)
            .where(AuditLog.action.like("guard.recover%"))
            .order_by(AuditLog.id)
        ).all()
        assert [(row.action, row.user_id) for row in rows] == [
            ("guard.recover.requested", 3),
            ("guard.recover", 3),
        ]
        assert rows[1].details["recovered_path"] == recovered


def test_guard_action_keeps_health_responsive_during_both_audit_writes(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    async def exercise() -> None:
        loop = asyncio.get_running_loop()
        loop_thread = get_ident()
        write_started: asyncio.Queue[None] = asyncio.Queue()
        agent_entered = asyncio.Event()
        reply = asyncio.Event()

        @contextmanager
        def observe_write(db: Session) -> Iterator[None]:
            assert get_ident() != loop_thread
            loop.call_soon_threadsafe(write_started.put_nowait, None)
            with write_transaction(db):
                yield

        async def restore() -> dict:
            agent_entered.set()
            await reply.wait()
            return {"ok": True, "result": {**page()["items"][0], "status": "restored"}}

        monkeypatch.setattr(guard_routes, "write_transaction", observe_write)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as client,
        ):
            fake_agent.queue_response(restore())

            async def assert_responsive() -> None:
                await asyncio.wait_for(write_started.get(), 5)
                assert not pending.done()
                assert (
                    await asyncio.wait_for(client.get("/api/health"), 10)
                ).status_code == 200
                assert not pending.done()

            with Session(app.state.db) as writer, write_transaction(writer):
                pending = asyncio.create_task(
                    client.post(
                        "/api/client/guard/accounts/1/actions",
                        json={"id": FINDING_ID, "action": "restore"},
                    )
                )
                await assert_responsive()

            await asyncio.wait_for(agent_entered.wait(), 5)
            with Session(app.state.db) as writer, write_transaction(writer):
                reply.set()
                await assert_responsive()

            assert (await asyncio.wait_for(pending, 5)).status_code == 204

    asyncio.run(exercise())


@mark.parametrize("queue_full", [False, True])
def test_guard_scan_job_deduplicates_path_alerts(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch, queue_full: bool
) -> None:
    with Session(app.state.db) as db, write_transaction(db):
        db.get_one(User, 1).email_verified_at = utcnow()
        if queue_full:
            monkeypatch.setattr(bus, "MAX_PENDING_PER_CHANNEL", 1)
            bus.publish(
                db,
                bus.EventKind.BACKUP_FAILED,
                "account:1",
                "1",
                "Backup failed.",
                account=db.get_one(Account, 1),
            )
    client = TestClient(app, base_url=ORIGIN, headers=headers())
    path = "/api/client/guard/accounts/1/scan"
    first = client.post(path)
    assert first.status_code == 202
    assert client.post(path).json()["id"] == first.json()["id"]

    async def exercise() -> None:
        with Session(app.state.db) as db:
            job = db.get(Job, int(first.json()["id"]))
            assert job is not None
            db.expunge(job)
        async with fake_agent.serve():
            agent = AgentClient(fake_agent.socket_path)
            for _ in range(2):
                fake_agent.queue_result(
                    {
                        "complete": False,
                        "scanned": 5,
                        "skipped": 1,
                        "errors": 0,
                        "clamav": "unavailable",
                    }
                )
                fake_agent.queue_result(
                    {
                        "complete": True,
                        "scanned": 7,
                        "skipped": 1,
                        "busy": 1,
                        "errors": 0,
                        "clamav": "unavailable",
                    }
                )
                fake_agent.queue_result(page())
                result = await guard.run_scan(app.state.db, agent, job)
                assert result.error is None
                assert result.result == {
                    "scanned": 7,
                    "skipped": 1,
                    "busy": 1,
                    "errors": 0,
                    "clamav": "unavailable",
                }
        assert (
            fake_agent.calls[0]["params"]["scan_id"]
            == fake_agent.calls[1]["params"]["scan_id"]
        )
        assert fake_agent.calls[0]["params"]["quarantine"] == ["high"]
        assert fake_agent.calls[0]["params"]["start"] is True
        assert fake_agent.calls[1]["params"]["start"] is False
        assert all(call["params"]["account_id"] == 1 for call in fake_agent.calls)

    asyncio.run(exercise())
    with Session(app.state.db) as db, db.begin():
        job = db.get(Job, int(first.json()["id"]))
        assert job is not None
        job.status = "ok"
        deliveries = db.scalars(
            select(NotificationDelivery).where(
                NotificationDelivery.kind == "guard_finding"
            )
        ).all()
        assert {row.user_id for row in deliveries} == {1, 3}
        assert {row.channel for row in deliveries} == {"email"}
        assert len(deliveries) == 2
        assert all(FINDING_PATH in row.message for row in deliveries)
        assert {row.status for row in deliveries} == {"queued"}
        if queue_full:
            assert all(
                row.last_error == "Waiting for a delivery queue slot."
                for row in deliveries
            )
            assert all(row.due_at is None and row.attempts == 0 for row in deliveries)
        assert db.get(GuardAlert, FINDING_ID) is not None
    if queue_full:
        attempts = worker.claim(app.state.db, app.state.settings)
        assert len(attempts) == 2 and all(
            attempt.kind == bus.EventKind.BACKUP_FAILED for attempt in attempts
        )
        for attempt in attempts:
            worker.finish(app.state.db, attempt, None)
        promoted = worker.claim(app.state.db, app.state.settings)
        assert len(promoted) == 2 and all(
            attempt.kind == bus.EventKind.GUARD_FINDING for attempt in promoted
        )
    assert client.post(path).status_code == 429


def test_guard_scan_time_slice_resumes_same_job_and_reports_later_findings(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    monkeypatch.setattr(guard, "SCAN_SLICE_SECONDS", 0)
    response = TestClient(app, base_url=ORIGIN, headers=headers()).post(
        "/api/client/guard/accounts/1/scan"
    )
    assert response.status_code == 202
    job_id = int(response.json()["id"])

    async def exercise() -> None:
        with Session(app.state.db) as db:
            job = db.get(Job, job_id)
            assert job is not None
            db.expunge(job)
        partial = {
            "complete": False,
            "scanned": 256,
            "skipped": 1,
            "errors": 0,
            "clamav": "active",
        }
        async with fake_agent.serve():
            agent = AgentClient(fake_agent.socket_path)
            fake_agent.queue_result(partial)
            fake_agent.queue_result(
                {"items": [], "next_before": None, "allow_list": []}
            )
            first = await guard.run_scan(app.state.db, agent, job)
            assert first.reconcile and first.error is None
            fake_agent.queue_result({**partial, "scanned": 520})
            fake_agent.queue_result(
                {"items": [], "next_before": None, "allow_list": []}
            )
            assert await guard.resume_scan(app.state.db, agent, job) is None
            fake_agent.queue_result({**partial, "complete": True, "scanned": 600})
            fake_agent.queue_result(page())
            final = await guard.resume_scan(app.state.db, agent, job)
            assert (
                final is not None and final.error is None and final.result is not None
            )
            assert final.result["scanned"] == 600
        scans = [
            call["params"] for call in fake_agent.calls if call["op"] == guard.SCAN
        ]
        assert [call["start"] for call in scans] == [True, False, False]
        assert len({call["scan_id"] for call in scans}) == 1

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        assert db.get(GuardAlert, FINDING_ID) is not None


def test_guard_scheduler_retries_failed_scans_before_next_day(app: FastAPI) -> None:
    guard.queue_scheduled(app.state.db)
    now = utcnow()
    with Session(app.state.db) as db, db.begin():
        alice, bob = db.scalars(
            select(Job).where(Job.kind == guard.SCAN).order_by(Job.account_id)
        ).all()
        alice.status = "failed"
        alice.finished_at = now
        bob.status = "ok"
        bob.finished_at = now - timedelta(hours=2)
    guard.queue_scheduled(app.state.db)
    with Session(app.state.db) as db, db.begin():
        jobs = db.scalars(
            select(Job).where(Job.kind == guard.SCAN).order_by(Job.id)
        ).all()
        assert len(jobs) == 2
        jobs[0].finished_at = now - timedelta(hours=2)
    guard.queue_scheduled(app.state.db)
    with Session(app.state.db) as db:
        queued = db.scalars(
            select(Job).where(Job.kind == guard.SCAN, Job.status == "queued")
        ).all()
        assert [job.account_id for job in queued] == [1]


def test_guard_schedules_each_due_account_and_saves_policy(app: FastAPI) -> None:
    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    url = "/api/admin/guard/policy"
    assert admin.get(url).json() == {
        "scheduled": True,
        "on_upload": False,
        "quarantine": ["high"],
        "retention_days": 30,
    }
    guard.queue_scheduled(app.state.db)
    guard.queue_scheduled(app.state.db)
    with Session(app.state.db) as db, db.begin():
        jobs = db.scalars(select(Job).where(Job.kind == guard.SCAN)).all()
        assert [job.account_id for job in jobs] == [1, 2]
        for job in jobs:
            job.status = "ok"
            job.created_at = utcnow() - timedelta(days=2)
    assert (
        admin.put(
            url,
            json={"scheduled": False, "quarantine": ["medium"], "retention_days": 2},
        ).status_code
        == 200
    )
    saved = guard.queue_scheduled(app.state.db)
    assert saved.quarantine == ["medium"] and saved.retention_days == 2
    with Session(app.state.db) as db:
        assert len(db.scalars(select(Job).where(Job.kind == guard.SCAN)).all()) == 2
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "guard.policy"))
            is not None
        )


def test_upload_scans_continue_during_a_hanging_alert_lookup(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(app.state.db) as db, write_transaction(db):
        db.get_one(User, 1).email_verified_at = utcnow()
    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    assert admin.put(
        "/api/admin/guard/policy",
        json={
            "scheduled": False,
            "on_upload": True,
            "quarantine": ["medium"],
            "retention_days": 30,
        },
    ).json()["on_upload"]
    engine = app.state.db
    agent = AgentClient(fake_agent.socket_path)
    fake_agent.script_guard_alert = True
    with Session(engine) as db:
        value = guard.policy(db)

    async def exercise() -> None:
        async with fake_agent.serve():
            pending = {"user": "alice", "incarnation": INCARNATION}
            fake_agent.queue_result({**pending, "user": "noaccount"})
            await guard._upload_turn(engine, agent, value)
            assert [call["op"] for call in fake_agent.calls] == ["guard.upload_pending"]

            fake_agent.queue_result(pending)
            fake_agent.queue_error("conflict", "Account changed")
            await guard._upload_turn(engine, agent, value)
            assert [call["op"] for call in fake_agent.calls[-2:]] == [
                "guard.upload_pending",
                "guard.upload_scan",
            ]

            fake_agent.queue_result(pending)
            fake_agent.queue_result({"alert": FINDING_ID})
            await guard._upload_turn(engine, agent, value)
            assert fake_agent.calls[-1]["params"] == {
                "user": "alice",
                "account_id": 1,
                "incarnation": INCARNATION,
                "quarantine": ["medium"],
            }

            alert = {"alert": {**pending, "account_id": 1, "id": FINDING_ID}}
            lookup_started = asyncio.Event()

            async def hang_lookup() -> dict:
                lookup_started.set()
                await asyncio.Event().wait()
                raise AssertionError("Lookup unexpectedly finished")

            fake_agent.queue_result(alert)
            fake_agent.queue_response(hang_lookup())
            delivery = asyncio.create_task(guard._upload_alert_turn(engine, agent))
            await asyncio.wait_for(lookup_started.wait(), 10)
            assert fake_agent.calls[-1]["params"] == {
                **pending,
                "account_id": 1,
                "before": None,
            }
            fake_agent.queue_result({**pending, "user": "bob"})
            fake_agent.queue_result({"alert": None})
            await guard._upload_turn(engine, agent, value)
            assert not delivery.done()
            assert fake_agent.calls[-1]["op"] == "guard.upload_scan"
            assert fake_agent.calls[-1]["params"]["account_id"] == 2
            with raises(TimeoutError):
                await delivery

            fake_agent.queue_result(alert)
            fake_agent.queue_error("internal", "Finding lookup failed")
            with raises(AgentInternalError):
                await guard._upload_alert_turn(engine, agent)
            assert fake_agent.calls[-1]["op"] == "guard.list"

            for _ in range(2):
                fake_agent.queue_result(alert)
                fake_agent.queue_result(page())
                fake_agent.queue_result({"alert": None})
                assert await guard._upload_alert_turn(engine, agent)

    asyncio.run(exercise())
    assert fake_agent.calls[-1]["params"] == {
        "user": "alice",
        "account_id": 1,
        "incarnation": INCARNATION,
        "quarantine": [],
        "ack": FINDING_ID,
    }
    with Session(engine) as db:
        assert [row.account_id for row in db.scalars(select(GuardAlert))] == [1]
        assert len(db.scalars(select(NotificationDelivery)).all()) == 2
        assert (
            len(
                db.scalars(
                    select(AuditLog).where(AuditLog.action == "guard.detect")
                ).all()
            )
            == 1
        )


def test_upload_policy_remains_readable_by_the_previous_release(app: FastAPI) -> None:
    class PreviousPolicy(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)

        scheduled: bool
        quarantine: list[guard.Severity]
        retention_days: int

    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    for enabled in (True, False):
        base = {"scheduled": False, "quarantine": ["medium"], "retention_days": 2}
        response = admin.put(
            "/api/admin/guard/policy", json={**base, "on_upload": enabled}
        )
        assert response.status_code == 200
        with Session(app.state.db) as db:
            previous_setting = db.get(Setting, guard.SETTING)
            assert previous_setting is not None
            assert (
                PreviousPolicy.model_validate(previous_setting.value).model_dump()
                == base
            )
            assert guard.policy(db).on_upload is enabled


def test_quarantine_audit_survives_removed_account_and_retries_until_committed(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    fake_agent.script_guard_audit = True
    engine = app.state.db
    agent = AgentClient(fake_agent.socket_path)
    event = {
        "id": FINDING_ID,
        "user": "alice",
        "account_id": 999,
        "path": FINDING_PATH,
        "severity": "high",
    }
    stop = asyncio.Event()

    @contextmanager
    def failing_commit(db: Session) -> Iterator[None]:
        with write_transaction(db):
            yield
            raise OperationalError("injected commit failure", None, Exception())

    async def acknowledge() -> dict:
        with Session(engine) as db:
            rows = db.scalars(
                select(AuditLog).where(AuditLog.action == "guard.auto_quarantine")
            ).all()
            assert len(rows) == 1
            assert rows[0].user_id is None
            assert rows[0].target == f"guard:{FINDING_ID}"
            assert rows[0].details == {
                "account_id": 999,
                "account": "alice",
                "path": FINDING_PATH,
                "severity": "high",
                "status": "quarantined",
            }
        return {"ok": True, "result": {"event": None}}

    async def acknowledge_and_stop() -> dict:
        result = await acknowledge()
        stop.set()
        return result

    async def exercise() -> None:
        async with fake_agent.serve():
            with Session(engine) as db:
                assert db.get(Account, 999) is None
                assert not guard.policy(db).on_upload
            with monkeypatch.context() as patch:
                patch.setattr(guard, "write_transaction", failing_commit)
                fake_agent.queue_result({"event": event})
                with raises(OperationalError):
                    await guard._deliver_quarantine_audit(engine, agent)
            assert [call["op"] for call in fake_agent.calls] == ["guard.audit"]
            assert fake_agent.calls[0]["params"] == {}
            fake_agent.queue_result({"event": event})
            fake_agent.queue_response(acknowledge())
            assert await guard._deliver_quarantine_audit(engine, agent)
            # A dropped acknowledgment can replay the event on a later worker run.
            fake_agent.queue_result({"event": event})
            fake_agent.queue_response(acknowledge_and_stop())
            await asyncio.wait_for(
                guard.run_quarantine_audits(engine, agent, stop), timeout=5
            )
            assert fake_agent.calls[-1]["params"] == {
                "ack": FINDING_ID,
                "user": "alice",
            }

    asyncio.run(exercise())
    assert all(call["op"] == "guard.audit" for call in fake_agent.calls)


def test_quarantine_audit_drains_another_account_after_a_busy_receipt(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    fake_agent.script_guard_audit = True
    engine = app.state.db
    with Session(engine) as db, write_transaction(db):
        db.get_one(User, 1).email_verified_at = utcnow()
        db.get_one(User, 2).email_verified_at = utcnow()
    agent = AgentClient(fake_agent.socket_path)
    alice = {
        "id": FINDING_ID,
        "user": "alice",
        "account_id": 1,
        "path": FINDING_PATH,
        "severity": "high",
    }
    bob = {
        **alice,
        "id": "b" * 32,
        "user": "bob",
        "account_id": 2,
        "path": "/home/bob/web/inert.php",
    }

    async def exercise() -> None:
        async with fake_agent.serve():
            fake_agent.queue_result({"event": alice})
            fake_agent.queue_error("conflict", "Alice is busy")
            with raises(AgentConflictError):
                await guard._deliver_quarantine_audit(engine, agent)
            for event in [bob, alice]:
                fake_agent.queue_result({"event": event})
                fake_agent.queue_result({"event": None})
                assert await guard._deliver_quarantine_audit(engine, agent)
                assert fake_agent.calls[-1]["params"] == {
                    "ack": event["id"],
                    "user": event["user"],
                }

    asyncio.run(exercise())
    with Session(engine) as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action == guard.AUTO_QUARANTINE)
        ).all()
        assert {row.target: row.details["account_id"] for row in rows} == {
            f"guard:{alice['id']}": 1,
            f"guard:{bob['id']}": 2,
        }
        assert len(rows) == 2
        deliveries = db.scalars(
            select(NotificationDelivery).where(
                NotificationDelivery.kind == bus.EventKind.GUARD_QUARANTINE
            )
        ).all()
        assert {(row.account_id, row.user_id) for row in deliveries} == {
            (1, 1),
            (1, 3),
            (2, 2),
            (2, 3),
        }
        assert len(deliveries) == 4
