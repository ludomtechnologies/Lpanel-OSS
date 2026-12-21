from __future__ import annotations

import asyncio
import fcntl
import json
import os
import subprocess
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from conftest import AgentCall
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from pydantic import JsonValue
from sqlalchemy import insert, select
from sqlalchemy.orm import Session
from starlette.types import Message, Receive, Scope, Send
from typer.testing import CliRunner

from lpanel import cli
from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import create_db_engine, db_path, migrate
from lpanel.main import create_app
from lpanel.middleware import API_BODY_LIMIT, REBUILD_BODY_LIMIT
from lpanel.models import (
    Account,
    AuditLog,
    Job,
    PhpMyAdminUpdate,
    Plan,
    RebuildDispatch,
    Site,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import hosted_config, php_versions, phpmyadmin, system
from lpanel.services import jobs as job_service
from lpanel.services.auth import token_hash, utcnow

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeAgent

ADMIN_COOKIES = {SESSION_COOKIE: "admin-session", CSRF_COOKIE: "admin-csrf"}
ADMIN_HEADERS = {CSRF_HEADER: "admin-csrf"}
REBUILD_PLAN = {"create": [], "change": [], "delete": [], "unmanaged": []}
UPDATE_ATTEMPT_ID = "a" * 32
PHPMYADMIN = "tools/phpmyadmin"


def rebuild_apply_params(call: AgentCall) -> dict[str, JsonValue]:
    params = call["params"].copy()
    assert isinstance(params.pop("dispatch_deadline_ns"), int)
    return params


def queue_rebuild_with_connection_limits(fake_agent: FakeAgent) -> None:
    fake_agent.queue_result(REBUILD_PLAN)
    for user in ("activeuser", "pauseduser"):
        fake_agent.queue_result({"user": user, "max_user_connections": 20})


@pytest.fixture
def settings(tmp_path: Path, fake_agent: FakeAgent) -> Settings:
    config = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        agent_socket=fake_agent.socket_path,
    )
    migrate(config.db_url)
    with Session(create_db_engine(config.db_url)) as db, db.begin():
        db.add_all(
            [
                User(
                    id=1,
                    username="operator",
                    name="Operator",
                    role="admin",
                    password_hash="unused",
                ),
                User(
                    id=2,
                    email="owner@example.test",
                    name="Owner",
                    role="client",
                    password_hash="unused",
                ),
                Plan(
                    id=1,
                    slug="small",
                    name="Small",
                    description="",
                    price_cents=0,
                    currency="USD",
                    period="monthly",
                    disk_mb=100,
                    bandwidth_gb=1,
                    max_sites=2000,
                    max_databases=1,
                ),
            ]
        )
        db.flush()
        for user_id, role in [(1, "admin"), (2, "client")]:
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=token_hash(f"{role}-session"),
                    csrf_token=f"{role}-csrf",
                    ip="192.0.2.1",
                    user_agent="Test",
                    expires_at=utcnow() + timedelta(hours=1),
                )
            )
        db.add_all(
            [
                Account(id=1, owner_user_id=2, plan_id=1, username="activeuser"),
                Account(
                    id=2,
                    owner_user_id=2,
                    plan_id=1,
                    username="pauseduser",
                    status="suspended",
                ),
            ]
        )
        db.flush()
        db.add(
            Site(
                account_id=2,
                domain="example.test",
                php_version="8.3",
                aliases=["www.example.test"],
            )
        )
    return config


def test_system_routes_require_admin_host_role_and_csrf(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    routes = [
        ("GET", "/firewall"),
        ("PUT", "/firewall"),
        ("POST", "/firewall/confirm"),
        ("POST", "/firewall/cancel"),
        ("POST", "/firewall/unban"),
        ("GET", "/system/info"),
        ("GET", "/system/services"),
        ("GET", "/system/services/nginx"),
        ("GET", "/updates"),
        ("GET", "/jobs/1"),
        ("POST", "/system/services/nginx/restart"),
        ("POST", "/system/services/nginx/restart/1"),
        ("POST", "/system/services/nginx/start"),
        ("POST", "/system/services/nginx/stop"),
        ("POST", "/system/rebuild"),
        ("POST", "/updates/check"),
        ("POST", "/updates/apply"),
        ("GET", f"/{PHPMYADMIN}"),
        ("POST", f"/{PHPMYADMIN}/check"),
        ("POST", f"/{PHPMYADMIN}/update"),
        ("PATCH", f"/{PHPMYADMIN}/settings"),
        ("GET", "/tools/php-versions"),
        ("POST", "/tools/php-versions"),
    ]
    with TestClient(
        create_app(settings), base_url=f"https://{settings.admin_domain}"
    ) as api:
        for method, route in routes:
            path = f"/api/admin{route}"
            assert api.request(method, path).status_code == 401
            api.cookies.set(SESSION_COOKIE, "client-session")
            assert api.request(method, path).status_code == 401
            api.cookies.update(ADMIN_COOKIES)
            assert (
                api.request(
                    method,
                    path,
                    headers=ADMIN_HEADERS | {"Host": settings.panel_domain},
                ).status_code
                == 403
            )
            if method != "GET":
                assert api.request(method, path).status_code == 403
            api.cookies.clear()
    assert fake_agent.calls == []
    with Session(create_db_engine(settings.db_url)) as db:
        assert db.scalars(select(AuditLog)).all() == []


@pytest.mark.parametrize("status", ["succeeded", "failed", "timed_out"])
def test_service_control_returns_before_execution_and_audits_the_outcome(
    settings: Settings, fake_agent: FakeAgent, status: str
) -> None:
    app = create_app(settings)
    engine = app.state.db
    path = "/api/admin/system/services"
    inventory = {
        "services": [{"service": "mariadb", "status": "active", "critical": True}]
    }

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app, client=("192.0.2.1", 50000)),
                base_url=f"https://{settings.admin_domain}",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            fake_agent.queue_result(inventory)
            assert (await api.get(path)).json() == inventory
            assert (await api.post(f"{path}/mariadb/reload")).status_code == 422
            assert (
                await api.post(f"{path}/mariadb/stop", json={"confirmed": "true"})
            ).status_code == 422
            fake_agent.queue_error(
                "validation", "confirmation is required for this service"
            )
            assert (await api.post(f"{path}/mariadb/stop")).status_code == 422
            fake_agent.queue_result({})
            fake_agent.queue_result({})
            responses = await asyncio.gather(
                api.post(f"{path}/mariadb/stop", json={"confirmed": True}),
                api.post(f"{path}/mariadb/restart", json={"confirmed": True}),
            )
            accepted, conflict = sorted(responses, key=lambda reply: reply.status_code)
            assert accepted.status_code == 202
            assert conflict.status_code == 409
            assert conflict.json() == accepted.json()
            job_id = accepted.json()["job_id"]
            assert all(
                call["op"] in {"service.list", "service.validate"}
                for call in fake_agent.calls
            )

            poll_path = f"/api/admin/system/service-operations/{job_id}"
            pending = (await api.get(poll_path)).json()
            assert pending["status"] == "running"
            job = job_service.claim_next_job(
                engine, include_kind=system.SERVICE_CONTROL
            )
            assert job is not None and str(job.id) == job_id
            running = {"operation_id": job.id, "status": "running"}
            fake_agent.queue_result(running)
            dispatch = await system.run_service_control(app.state.agent, engine, job)
            assert dispatch.reconcile
            assert fake_agent.calls[-1]["op"] == f"service.{pending['action']}"
            assert fake_agent.calls[-1]["params"]["operation_id"] == job.id
            fake_agent.queue_result(running)
            assert await system.reconcile_service_control(app.state.agent, job) is None

            fake_agent.queue_result({})
            second = await api.post(f"{path}/mariadb/start", json={"confirmed": True})
            assert second.status_code == 409
            assert second.json() == {"job_id": job_id}
            fake_agent.queue_result({})
            other = await api.post(f"{path}/postfix/start")
            assert other.status_code == 202
            assert other.json()["job_id"] != job_id

            agent_outcome: dict[str, JsonValue] = {
                "operation_id": job.id,
                "status": status,
            }
            if status == "failed":
                agent_outcome["error"] = {"message": "Stop failed."}
            fake_agent.queue_result(agent_outcome)
            outcome = await system.reconcile_service_control(app.state.agent, job)
            assert outcome is not None
            job_service.finish_job(engine, job.id, outcome)
            assert (await api.get(poll_path)).json() == {
                **pending,
                "status": status,
                "error": outcome.error,
            }
            fake_agent.queue_result({})
            retry = await api.post(f"{path}/mariadb/start", json={"confirmed": True})
            assert retry.status_code == 202 and retry.json()["job_id"] != job_id
            with Session(engine) as db:
                audit = db.scalars(
                    select(AuditLog).where(
                        AuditLog.action == f"service.{pending['action']}"
                    )
                ).one()
                assert (audit.target, audit.user_id, audit.ip) == (
                    "mariadb",
                    1,
                    "192.0.2.1",
                )
                assert audit.details == {
                    "job_id": job_id,
                    "status": status,
                    "error": outcome.error,
                }

    asyncio.run(exercise())


@pytest.mark.parametrize("action", ["stop", "restart"])
def test_nginx_control_waits_for_its_requester_and_recovers_after_api_restart(
    settings: Settings, fake_agent: FakeAgent, action: str
) -> None:
    app = create_app(settings)
    engine = app.state.db
    path = f"system/services/nginx/{action}"
    kind = f"nginx.{action}"
    with Session(engine) as db, db.begin():
        db.add(
            User(
                id=3,
                username="other-admin",
                name="Other admin",
                role="admin",
                password_hash="unused",
            )
        )
        db.flush()
        db.add(
            LoginSession(
                user_id=3,
                token_hash=token_hash("other-admin-session"),
                csrf_token="admin-csrf",
                ip="192.0.2.2",
                user_agent="Test",
                expires_at=utcnow() + timedelta(hours=1),
            )
        )

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            fake_agent.queue_result({})
            accepted = await api.post(path, json={"confirmed": True})
            assert accepted.status_code == 202
            job_id = accepted.json()["job_id"]
            job = job_service.claim_next_job(engine, include_kind=kind)
            assert job is not None and str(job.id) == job_id
            worker = asyncio.create_task(
                system.run_service_control(app.state.agent, engine, job)
            )
            try:
                wrong_action = "stop" if action == "restart" else "restart"
                wrong_path = f"system/services/nginx/{wrong_action}/{job_id}"
                assert (await api.post(wrong_path)).status_code == 404
                api.cookies.set(SESSION_COOKIE, "other-admin-session")
                assert (await api.post(f"{path}/{job_id}")).status_code == 404
                api.cookies.set(SESSION_COOKIE, "admin-session")
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(asyncio.shield(worker), 0.1)
                assert [call["op"] for call in fake_agent.calls] == ["service.validate"]
                fake_agent.queue_result({"operation_id": job.id, "status": "running"})
                assert (await api.post(f"{path}/{job_id}")).status_code == 204
                assert (await api.post(f"{path}/{job_id}")).status_code == 204
                assert (await asyncio.wait_for(worker, 5)).reconcile
            finally:
                if not worker.done():
                    worker.cancel()
                    await asyncio.gather(worker, return_exceptions=True)

            # On startup the API reads the job it already dispatched and only polls the agent.
            recovered = job_service.recover_interrupted_jobs(engine, (kind,))
            assert [item.id for item in recovered] == [job.id]
            fake_agent.queue_result({"operation_id": job.id, "status": "succeeded"})
            outcome = await system.reconcile_service_control(
                app.state.agent, recovered[0]
            )
            assert outcome is not None
            job_service.finish_job(engine, job.id, outcome)
            poll_path = f"system/service-operations/{job_id}"
            assert (await api.get(poll_path)).json()["status"] == "succeeded"
            assert [call["op"] for call in fake_agent.calls] == [
                "service.validate",
                f"service.{action}",
                "service.operation",
            ]

    asyncio.run(exercise())


def test_unacknowledged_nginx_restart_expires(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    app = create_app(settings)
    engine = app.state.db
    with Session(engine) as db:
        prepared = system.prepare_service_control(
            db, "nginx", "restart", True, 1, "192.0.2.1"
        )
        job = job_service.claim_next_job(engine, include_kind=system.NGINX_RESTART)
        assert job is not None and str(job.id) == prepared.job_id
        with db.begin():
            stored = db.get(Job, job.id)
            assert stored is not None
            stored.created_at -= timedelta(minutes=1)
            job.created_at = stored.created_at
        assert not system.acknowledge_nginx_control(
            db, "restart", job.id, 1, "192.0.2.1"
        )
    outcome = asyncio.run(system.run_service_control(app.state.agent, engine, job))
    assert outcome.error == "The browser did not acknowledge the nginx restart in time."
    job_service.finish_job(engine, job.id, outcome)
    with Session(engine) as db:
        operation = system.get_service_operation(db, job.id)
        assert operation is not None and operation.status == "timed_out"
    assert fake_agent.calls == []


def test_resource_usage_requires_account_ownership_through_agent_reply(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        db.add(
            User(
                id=3,
                email="other@example.test",
                name="Other",
                role="client",
                password_hash="unused",
            )
        )
        db.flush()
        db.add(Account(id=3, owner_user_id=3, plan_id=1, username="otheruser"))

    report = {
        "supported": True,
        "groups": [
            {
                "label": "Account sessions",
                "cpu_usec": 200,
                "memory_bytes": 4096,
                "read_bytes": 0,
                "write_bytes": None,
                "tasks": 6,
            }
        ],
    }

    async def change_owner() -> dict[str, JsonValue]:
        with Session(engine) as db, db.begin():
            account = db.get_one(Account, 1)
            account.owner_user_id = 3
        return {"ok": True, "result": report}

    fake_agent.queue_result(report)
    path = "/api/client/accounts/{}/resource-usage"

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.panel_domain}",
            ) as api,
        ):
            assert (await api.get(path.format(1))).status_code == 401
            api.cookies.set(SESSION_COOKIE, "client-session")
            assert (await api.get(path.format(3))).status_code == 404
            assert fake_agent.calls == []
            own = await api.get(path.format(1))
            assert own.json() == report
            assert own.headers["cache-control"] == "no-store"
            fake_agent.queue_result(report)
            assert (
                await api.get(path.format(2), params={"client_id": 3})
            ).json() == report
            fake_agent.queue_response(change_owner())
            assert (await api.get(path.format(1))).status_code == 404

    asyncio.run(exercise())

    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("account.resource_usage", {"user": "activeuser", "client_id": 2}),
        ("account.resource_usage", {"user": "pauseduser", "client_id": 2}),
        ("account.resource_usage", {"user": "activeuser", "client_id": 2}),
    ]


def test_admin_resource_usage_requires_admin_role_and_host(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    path = "/api/admin/accounts/1/resource-usage"
    report = {"supported": True, "groups": []}
    fake_agent.queue_result(report)

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}",
            ) as api,
        ):
            api.cookies.set(SESSION_COOKIE, "client-session")
            assert (await api.get(path)).status_code == 401
            api.cookies.set(SESSION_COOKIE, "admin-session")
            assert (
                await api.get(path, headers={"host": settings.panel_domain})
            ).status_code == 403
            assert fake_agent.calls == []
            reply = await api.get(path)
            assert reply.json() == report
            assert reply.headers["cache-control"] == "no-store"

    asyncio.run(exercise())
    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("account.resource_usage", {"user": "activeuser", "client_id": 1}),
    ]


@pytest.fixture
def pma_current(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    current = tmp_path / "tools" / "phpmyadmin" / "current"
    release = current.parent / "5.2.9"
    release.mkdir(parents=True)
    (release / "index.php").touch()
    current.symlink_to(release.name)
    from lpanel.services.monitoring import metrics

    async def idle_metrics(*args: object) -> None:
        # This fixture's agent replies belong to the phpMyAdmin jobs.
        return None

    monkeypatch.setattr(metrics, "run", idle_metrics)
    monkeypatch.setattr(phpmyadmin, "CURRENT_LINK", current)
    return current


@pytest.mark.parametrize(
    "outcome", ["installed", "rejected", "internal", "unconfirmed"]
)
def test_phpmyadmin_tools_update_from_feed(
    settings: Settings,
    fake_agent: FakeAgent,
    pma_current: Path,
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
) -> None:
    feed_checks = 0

    def feed() -> list[str]:
        nonlocal feed_checks
        feed_checks += 1
        return ["6.0.0", "5.2.10"]

    monkeypatch.setattr(phpmyadmin, "fetch_versions", feed)
    monkeypatch.setattr(job_service, "POLL_INTERVAL", 0.1)
    call = AgentClient.call
    started = asyncio.Event()
    finish = asyncio.Event()
    now_ns = phpmyadmin.monotonic_ns
    dispatch_expired = False

    async def install(self, op, params=None, *, response_timeout=None):
        nonlocal dispatch_expired
        if op != phpmyadmin.INSTALL:
            return await call(self, op, params, response_timeout=response_timeout)
        assert response_timeout > 180
        assert params["dispatch_deadline_ns"] > now_ns()
        started.set()
        await finish.wait()
        try:
            result = await call(self, op, params, response_timeout=response_timeout)
        finally:
            dispatch_expired = True
        if outcome == "installed":
            release = pma_current.parent / params["version"]
            release.mkdir()
            (release / "index.php").touch()
            pma_current.unlink()
            pma_current.symlink_to(release.name)
        return result

    monkeypatch.setattr(AgentClient, "call", install)
    monkeypatch.setattr(
        phpmyadmin,
        "monotonic_ns",
        lambda: now_ns() + 60_000_000_000 * dispatch_expired,
    )
    if outcome == "installed":
        fake_agent.queue_result({"installed": True, "version": "6.0.0"})
    elif outcome == "rejected":
        fake_agent.queue_error(
            "command_failed", "phpMyAdmin release signing fingerprint mismatch"
        )
    elif outcome == "internal":
        fake_agent.queue_error(
            "internal", "cannot prepare phpMyAdmin installation files"
        )
        fake_agent.queue_result({"version": "5.2.9"})
    else:
        fake_agent.queue_result({"installed": True, "version": "5.2.10"})
        fake_agent.queue_result({"version": "5.2.9"})

    async def exercise() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            status = (await api.get(PHPMYADMIN)).json()
            assert status["installed_version"] == "5.2.9"
            assert status["latest_version"] is None
            assert status["pending_job_id"] is None
            assert status["auto_update"] is True
            assert (await api.post(f"{PHPMYADMIN}/check")).status_code == 204
            status = (await api.get(PHPMYADMIN)).json()
            assert status["latest_version"] == "6.0.0"
            assert status["update_available"] is True
            assert status["checked_at"] is not None

            for version, code in [("../6.0.0", 422), ("5.2.10", 409)]:
                updated = await api.post(
                    f"{PHPMYADMIN}/update", json={"version": version}
                )
                assert updated.status_code == code

            try:
                async with asyncio.timeout(15):
                    accepted = await api.post(
                        f"{PHPMYADMIN}/update", json={"version": "6.0.0"}
                    )
                    assert accepted.status_code == 202
                    job_id = accepted.json()["job_id"]
                    await started.wait()
                assert (await api.get(PHPMYADMIN)).json()["pending_job_id"] == job_id
                assert (await api.get(f"jobs/{job_id}")).json()["status"] == "running"
                duplicate = await api.post(
                    f"{PHPMYADMIN}/update", json={"version": "6.0.0"}
                )
                assert (
                    duplicate.status_code == 202 and duplicate.json() == accepted.json()
                )
                assert (await api.post(f"{PHPMYADMIN}/check")).status_code == 409
                assert (
                    await api.patch(
                        f"{PHPMYADMIN}/settings", json={"auto_update": False}
                    )
                ).status_code == 409
                assert feed_checks == 1
                assert fake_agent.calls == []
            finally:
                finish.set()

            async with asyncio.timeout(15):
                while True:
                    job = (await api.get(f"jobs/{job_id}")).json()
                    if job["status"] in {"ok", "failed"}:
                        break
                    await asyncio.sleep(0.01)
            status = (await api.get(PHPMYADMIN)).json()
            assert status["pending_job_id"] is None
            assert status["update_available"] == (outcome != "installed")
            if outcome == "installed":
                assert status["installed_version"] == "6.0.0"
                assert (job["status"], job["result"], job["error"]) == (
                    "ok",
                    {"version": "6.0.0"},
                    None,
                )
            else:
                assert status["installed_version"] == "5.2.9"
                assert job["status"] == "failed" and job["result"] is None
                assert (
                    job["error"]
                    == {
                        "rejected": "phpMyAdmin release signing fingerprint mismatch",
                        "internal": "cannot prepare phpMyAdmin installation files",
                        "unconfirmed": phpmyadmin.INSTALL_UNCONFIRMED,
                    }[outcome]
                )
            assert (
                await api.patch(f"{PHPMYADMIN}/settings", json={"auto_update": False})
            ).status_code == 204

    asyncio.run(exercise())
    assert fake_agent.calls[0]["params"]["version"] == "6.0.0"
    assert [item["op"] for item in fake_agent.calls] == [phpmyadmin.INSTALL] + (
        [phpmyadmin.STATUS] if outcome in {"internal", "unconfirmed"} else []
    )
    with TestClient(
        create_app(settings), base_url=f"https://{settings.admin_domain}"
    ) as api:
        api.cookies.update(ADMIN_COOKIES)
        assert api.get(f"/api/admin/{PHPMYADMIN}").json()["auto_update"] is False
    with Session(create_db_engine(settings.db_url)) as db:
        items = db.scalars(
            select(AuditLog)
            .where(AuditLog.action.like("tools.phpmyadmin.%"))
            .order_by(AuditLog.id)
        ).all()
        assert [(item.action, item.user_id, item.details) for item in items] == [
            ("tools.phpmyadmin.check", 1, {}),
            ("tools.phpmyadmin.install", 1, {"version": "6.0.0", "automatic": False}),
            ("tools.phpmyadmin.settings", 1, {"auto_update": False}),
        ]


@pytest.mark.parametrize(
    "case", ["patch", "minor", "disabled", "uninstalled", "offline", "pending"]
)
def test_scheduled_phpmyadmin_check(
    settings: Settings,
    fake_agent: FakeAgent,
    pma_current: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    def feed() -> list[str]:
        if case == "offline":
            raise phpmyadmin.FeedUnavailable
        return ["6.0.0", "5.3.0", "5.2.10"] if case != "minor" else ["5.3.0", "5.2.9"]

    monkeypatch.setattr(phpmyadmin, "fetch_versions", feed)
    monkeypatch.setattr(job_service, "POLL_INTERVAL", 0.1)
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        state = db.get_one(PhpMyAdminUpdate, 1)
        state.versions = ["5.2.10"]
        state.auto_update = case != "disabled"
        state.next_check_at = utcnow() - timedelta(days=1)
        if case == "pending":
            db.add(
                Job(
                    kind=phpmyadmin.INSTALL,
                    status="running",
                    params={
                        "version": "6.0.0",
                        "boot_id": phpmyadmin.BOOT_ID_PATH.read_text().strip(),
                        "deadline_ns": phpmyadmin.monotonic_ns() + 60_000_000_000,
                    },
                )
            )
    if case == "uninstalled":
        pma_current.unlink()
    if case == "patch":
        fake_agent.queue_result({"installed": True, "version": "5.2.10"})

    async def exercise() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            app.router.lifespan_context(app),
            asyncio.timeout(15),
        ):
            while True:
                with Session(engine) as db:
                    check = db.scalar(select(Job).where(Job.kind == phpmyadmin.CHECK))
                    installed = db.scalar(
                        select(Job).where(
                            Job.kind == phpmyadmin.INSTALL, Job.status == "ok"
                        )
                    )
                    if (
                        check is not None
                        and check.status in {"ok", "failed"}
                        and (case != "patch" or installed is not None)
                    ):
                        assert check.status == ("failed" if case == "offline" else "ok")
                        break
                await asyncio.sleep(0.01)

    asyncio.run(exercise())
    assert [(item["op"], item["params"]["version"]) for item in fake_agent.calls] == (
        [(phpmyadmin.INSTALL, "5.2.10")] if case == "patch" else []
    )
    with Session(engine) as db:
        status = phpmyadmin.status(db)
        assert status.check_failed == (case == "offline")
        assert status.latest_version == ("5.2.10" if case == "offline" else feed()[0])
        assert status.checked_at is not None
        assert db.get_one(PhpMyAdminUpdate, 1).next_check_at > utcnow() + timedelta(
            days=6
        )
        items = db.scalars(
            select(AuditLog).where(AuditLog.action == phpmyadmin.INSTALL)
        ).all()
        if case == "patch":
            assert [(item.user_id, item.details) for item in items] == [
                (None, {"version": "5.2.10", "automatic": True}),
            ]
        else:
            assert items == []


def test_first_phpmyadmin_check_keeps_its_due_time_across_restarts(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db:
        due = db.get_one(PhpMyAdminUpdate, 1).next_check_at
        assert due is not None and utcnow() < due < utcnow() + phpmyadmin.CHECK_INTERVAL

    enqueue_due_check = phpmyadmin._enqueue_due_check

    async def start() -> None:
        loop = asyncio.get_running_loop()
        scheduled = asyncio.Event()

        def record_schedule(engine):
            enqueue_due_check(engine)
            loop.call_soon_threadsafe(scheduled.set)

        monkeypatch.setattr(phpmyadmin, "_enqueue_due_check", record_schedule)
        app = create_app(settings)
        async with app.router.lifespan_context(app), asyncio.timeout(3):
            await scheduled.wait()
            with Session(engine) as db:
                assert db.get_one(PhpMyAdminUpdate, 1).next_check_at == due
                assert db.scalars(select(Job)).all() == []

    asyncio.run(start())
    asyncio.run(start())


@pytest.mark.parametrize("installed", [None, "6.0.0"])
def test_interrupted_phpmyadmin_job_reconciles_with_agent(
    settings: Settings,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    installed: str | None,
) -> None:
    monkeypatch.setattr(job_service, "POLL_INTERVAL", 0.01)
    fake_agent.queue_error("conflict", "installation is in progress")
    fake_agent.queue_result({"version": installed})
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        db.add(
            Job(kind=phpmyadmin.INSTALL, status="running", params={"version": "6.0.0"})
        )

    async def exercise() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            app.router.lifespan_context(app),
            asyncio.timeout(3),
        ):
            while True:
                with Session(engine) as db:
                    job = db.get_one(Job, 1)
                    if job.status != "running":
                        if installed is None:
                            assert (job.status, job.error) == (
                                "failed",
                                phpmyadmin.INSTALL_UNCONFIRMED,
                            )
                        else:
                            assert (job.status, job.result) == (
                                "ok",
                                {"version": installed},
                            )
                        break
                await asyncio.sleep(0.01)

    asyncio.run(exercise())
    assert [item["op"] for item in fake_agent.calls] == [phpmyadmin.STATUS] * 2


@pytest.mark.parametrize(
    ("path", "limit", "error"),
    [
        ("/api/admin/system/rebuild", REBUILD_BODY_LIMIT, "Rebuild"),
        ("/api/admin/system/rebuild/", REBUILD_BODY_LIMIT, "Rebuild"),
        ("/api/admin/updates/apply", API_BODY_LIMIT, "API"),
        ("/api/admin/sites", API_BODY_LIMIT, "Site"),
        ("/api/admin/sites/1", API_BODY_LIMIT, "Site"),
        ("/api/client/sites", API_BODY_LIMIT, "API"),
        ("/api/public/plans", API_BODY_LIMIT, "API"),
        ("/api/health", API_BODY_LIMIT, "API"),
        ("/api", API_BODY_LIMIT, "API"),
    ],
)
@pytest.mark.parametrize("framing", ["chunked", "declared", "underreported"])
def test_api_body_limit_rejects_before_routing(
    settings: Settings, path: str, limit: int, error: str, framing: str
) -> None:
    headers = [
        (b"host", settings.admin_domain.encode()),
        (b"content-type", b"application/json"),
    ]
    if framing == "chunked":
        headers.append((b"transfer-encoding", b"chunked"))
    else:
        length = limit + 1 if framing == "declared" else 1
        headers.append((b"content-length", str(length).encode()))
    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": headers,
    }
    chunks = iter((b"x" * limit, b"x"))
    reads = 0
    messages: list[Message] = []

    async def receive() -> Message:
        nonlocal reads
        reads += 1
        return {"type": "http.request", "body": next(chunks), "more_body": True}

    async def send(message: Message) -> None:
        messages.append(message)

    asyncio.run(create_app(settings)(scope, receive, send))
    assert reads == (0 if framing == "declared" else 2)
    assert messages[0]["status"] == 413
    assert json.loads(messages[1]["body"]) == {"detail": f"{error} request too large."}


def test_system_routes_use_agent_and_audit_admin_requests(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    info = {
        "distro": None,
        "kernel": None,
        "uptime_seconds": None,
        "load": [0.1, 0.2, 0.3],
        "memory": None,
        "disk": None,
        "php_versions": ["8.3"],
        "version": "dev",
        "health": {
            "status": "degraded",
            "recovery_errors": [
                {"service": "nginx", "message": "Recovery is pending."}
            ],
        },
    }
    fake_agent.queue_result(info)
    fake_agent.queue_result({"service": "nginx", "status": "active"})
    fake_agent.queue_result({})
    fake_agent.queue_result(REBUILD_PLAN)
    fake_agent.queue_result({"exit_code": 10})
    started = {
        "started": True,
        "unit": "lpanel-update-manual.service",
        "attempt_id": UPDATE_ATTEMPT_ID,
    }
    fake_agent.queue_result(started)
    fake_agent.queue_error("conflict", "Configuration is busy.")

    async def exercise() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app, client=("192.0.2.1", 50000)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            assert (await api.get("system/info")).json() == info
            assert (await api.get("system/services/nginx")).json()["status"] == "active"
            assert (
                await api.post(
                    "system/services/mariadb/restart", json={"confirmed": True}
                )
            ).status_code == 202
            assert (
                await api.post("system/rebuild", json={"accounts": []})
            ).status_code == 422
            body = b'{"dry_run":true}'
            rebuilt = await api.post(
                "system/rebuild",
                content=body.ljust(REBUILD_BODY_LIMIT, b" "),
                headers={"content-type": "application/json"},
            )
            assert rebuilt.json() == REBUILD_PLAN
            assert rebuilt.headers["cache-control"] == "no-store"
            assert (await api.post("updates/check")).json() == {"exit_code": 10}
            applied = await api.post("updates/apply")
            assert applied.status_code == 202
            assert applied.json() == started
            failure = await api.post("system/rebuild")
            assert failure.status_code == 409
            assert failure.json()["code"] == "conflict"

    asyncio.run(exercise())
    state = {
        "accounts": [
            {"user": "activeuser", "suspended": False},
            {"user": "pauseduser", "suspended": True},
        ],
        "sites": [
            {
                "user": "pauseduser",
                "domain": "example.test",
                "php": "8.3",
                "aliases": ["www.example.test"],
            }
        ],
    }
    assert [(call["op"], call["params"]) for call in fake_agent.calls[:-1]] == [
        ("system.info", {}),
        ("service.status", {"service": "nginx"}),
        ("service.validate", {"service": "mariadb", "confirmed": True}),
        ("system.rebuild", {**state, "dry_run": True}),
        ("update.check", {}),
        ("update.apply", {}),
    ]
    apply = fake_agent.calls[-1]
    assert apply["op"] == "system.rebuild"
    assert rebuild_apply_params(apply) == {**state, "dry_run": False}
    with Session(create_db_engine(settings.db_url)) as db:
        assert db.get(RebuildDispatch, 1) is None
        records = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.action, row.target, row.details) for row in records] == [
            ("job.enqueue", "job:1", {"service": "mariadb", "action": "restart"}),
            ("system.rebuild", "system", {"dry_run": True}),
            ("update.check", "panel", {}),
            ("update.apply", "panel", {}),
            ("system.rebuild", "system", {"dry_run": False}),
        ]
        assert all(row.user_id == 1 and row.ip == "192.0.2.1" for row in records)


def test_large_rebuild_sends_complete_session(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.execute(
            insert(Site),
            [
                {
                    "account_id": 2,
                    "domain": f"site{index}.example.test",
                    "php_version": "8.3",
                    "aliases": [
                        f"{label * 60}.{'x' * 60}.site{index}.example.test"
                        for label in "abcdef"
                    ],
                }
                for index in range(1200)
            ],
        )
    session_id = "a" * 32
    fake_agent.queue_result({"session_id": session_id})
    fake_agent.queue_result({"next_index": 1})
    fake_agent.queue_result({"next_index": 2})
    queue_rebuild_with_connection_limits(fake_agent)

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            assert (await api.post("/api/admin/system/rebuild")).json() == REBUILD_PLAN

    asyncio.run(exercise())
    begin, first, second, apply, *limits = fake_agent.calls
    assert [call["op"] for call in limits] == ["db.set_connection_limit"] * 2
    assert (begin["op"], begin["params"]) == ("system.rebuild_begin", {"chunks": 2})
    for index, call in enumerate([first, second]):
        assert call["op"] == "system.rebuild_append"
        assert call["params"]["session_id"] == session_id
        assert call["params"]["index"] == index
    assert (apply["op"], rebuild_apply_params(apply)) == (
        "system.rebuild",
        {"session_id": session_id, "dry_run": False},
    )
    accounts = [
        entry for chunk in [first, second] for entry in chunk["params"]["accounts"]
    ]
    sites = [entry for chunk in [first, second] for entry in chunk["params"]["sites"]]
    assert [entry["user"] for entry in accounts] == ["activeuser", "pauseduser"]
    assert [entry["domain"] for entry in sites] == [
        "example.test",
        *(f"site{index}.example.test" for index in range(1200)),
    ]


@pytest.mark.parametrize("first", ["cli_rebuild", "api_rebuild", "cli_delete"])
def test_rebuild_and_site_delete_exclude_each_other_across_entry_points(
    settings: Settings,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    first: str,
) -> None:
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path / "missing-config")
    monkeypatch.setattr(cli, "_prepare_db_access", lambda: None)
    monkeypatch.setenv("LPANEL_DB_URL", settings.db_url)
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(fake_agent.socket_path))
    if first == "cli_delete":
        fake_agent.queue_result({"deleted": True})
    else:
        queue_rebuild_with_connection_limits(fake_agent)
        fake_agent.queue_result({"deleted": True})
    queue_rebuild_with_connection_limits(fake_agent)

    async def exercise() -> None:
        entered_rpc = asyncio.Event()
        release_rpc = asyncio.Event()
        handle_connection = fake_agent._handle_connection

        async def pause_rpc(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            entered_rpc.set()
            await release_rpc.wait()
            await handle_connection(reader, writer)

        monkeypatch.setattr(fake_agent, "_handle_connection", pause_rpc)
        runner = CliRunner()
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):

            async def start_operation() -> None:
                if first == "api_rebuild":
                    result = await api.post("system/rebuild")
                    assert result.status_code == 200, result.text
                else:
                    args = (
                        ["site", "delete", "1"]
                        if first == "cli_delete"
                        else ["rebuild"]
                    )
                    result_cli = await asyncio.to_thread(runner.invoke, cli.app, args)
                    assert result_cli.exit_code == 0, result_cli.output

            running = asyncio.create_task(start_operation())
            try:
                await asyncio.wait_for(entered_rpc.wait(), timeout=5)
                async with asyncio.timeout(5):
                    if first == "api_rebuild":
                        refusal = await asyncio.to_thread(
                            runner.invoke, cli.app, ["site", "delete", "1"]
                        )
                        assert refusal.exit_code == 1, refusal.output
                        assert "in progress" in refusal.stderr
                    else:
                        response = (
                            await api.post("system/rebuild")
                            if first == "cli_delete"
                            else await api.delete("sites/1")
                        )
                        assert response.status_code == 409, response.text
                        assert "in progress" in response.text
            finally:
                release_rpc.set()
                await running

            if first != "cli_delete":
                assert (await api.delete("sites/1")).status_code == 204
            assert (await api.post("system/rebuild")).status_code == 200

    asyncio.run(exercise())
    rebuild_calls = [
        "system.rebuild",
        "db.set_connection_limit",
        "db.set_connection_limit",
    ]
    assert [call["op"] for call in fake_agent.calls] == (
        ["site.delete", *rebuild_calls]
        if first == "cli_delete"
        else [*rebuild_calls, "site.delete", *rebuild_calls]
    )
    assert fake_agent.calls[-3]["params"]["sites"] == []


def test_rebuild_refuses_to_restore_a_site_with_an_unconfirmed_delete(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    fake_agent.queue_response(b"")

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            assert (await api.delete("sites/1")).status_code == 503
            response = await api.post("system/rebuild")
            assert response.status_code == 409, response.text
            assert "reconcile pending site operations" in response.text

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["site.delete"]


def test_lost_rebuild_reply_blocks_mutations_until_its_dispatch_deadline(
    settings: Settings, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1
    call = AgentClient.call

    async def check_timeout(self, op, params=None, *, response_timeout=None):
        if op == "system.rebuild":
            assert response_timeout is not None and response_timeout >= 180.0
        return await call(self, op, params, response_timeout=response_timeout)

    monkeypatch.setattr(AgentClient, "call", check_timeout)
    monkeypatch.setattr(hosted_config, "monotonic_ns", lambda: now)
    fake_agent.queue_response(b"")
    fake_agent.queue_result({"deleted": True})

    async def exercise() -> None:
        nonlocal now
        async with fake_agent.serve():
            async with AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api:
                assert (await api.post("system/rebuild")).status_code == 503
            with Session(create_db_engine(settings.db_url)) as db:
                deadline = db.get_one(RebuildDispatch, 1).deadline_ns
            assert deadline == now + 105_000_000_000
            assert fake_agent.calls[0]["params"]["dispatch_deadline_ns"] == deadline
            async with AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as peer:
                response = await peer.delete("sites/1")
                assert response.status_code == 409, response.text
                assert "may still be applying" in response.text
                now = deadline
                assert (await peer.delete("sites/1")).status_code == 204

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "system.rebuild",
        "site.delete",
    ]


def test_updater_liveness_tracks_a_lock_inherited_from_flock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "update.lock"
    liveness = path.with_suffix(".live")
    monkeypatch.setattr(system, "UPDATE_LOCK_FILE", path)
    monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
    assert system.updater_running() is False
    path.touch(mode=0o600)
    with path.open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert system.updater_running() is True
    assert system.updater_running() is False
    os.mkfifo(liveness, mode=0o644)
    assert system.updater_running() is False

    # Match `exec 9>>"$LOCK"; flock -n 9`: the acquiring subprocess exits
    # while its parent retains the lock's open file description.
    with liveness.open("r+b", buffering=0), path.open("ab") as lock:
        fd = lock.fileno()
        subprocess.run(["flock", "-n", str(fd)], check=True, pass_fds=(fd,))
        with path.open("rb") as contender, pytest.raises(BlockingIOError):
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert system.updater_running() is True
    assert system.updater_running() is False
    with path.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_updater_liveness_requires_a_trusted_fifo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "update.lock"
    liveness = path.with_suffix(".live")
    monkeypatch.setattr(system, "UPDATE_LOCK_FILE", path)
    monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
    liveness.touch()
    assert system.updater_running() is None
    liveness.unlink()
    os.mkfifo(liveness, mode=0o644)
    with liveness.open("r+b", buffering=0):
        liveness.chmod(0o666)
        assert system.updater_running() is None
        liveness.chmod(0o644)
        monkeypatch.setattr(system, "_UPDATER_UID", os.getuid() + 1)
        assert system.updater_running() is None
        monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
        liveness.rename(tmp_path / "other.live")
        liveness.symlink_to(tmp_path / "other.live")
        assert system.updater_running() is None


def test_updates_reads_published_status_and_installed_version(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status_file = tmp_path / "update-status.json"
    manual_file = tmp_path / "manual-update-status.json"
    lock_file = tmp_path / "lpanel-update.lock"
    monkeypatch.setattr(system, "UPDATE_STATUS_FILE", status_file)
    monkeypatch.setattr(system, "MANUAL_UPDATE_STATUS_FILE", manual_file)
    monkeypatch.setattr(system, "UPDATE_LOCK_FILE", lock_file)
    monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
    monkeypatch.setattr("sys.prefix", str(tmp_path / "venv"))
    (tmp_path / "VERSION").write_text("1.5.0-beta.1\n", encoding="utf-8")
    status = {
        "state": "available",
        "message": "An update is available",
        "current": "1.4.0",
        "latest": "1.5.0-beta.2",
        "channel": "beta",
        "auto_update": False,
        "checked_at": "2026-12-01T12:00:00Z",
    }
    path = "/api/admin/updates"
    with TestClient(
        create_app(settings), base_url=f"https://{settings.admin_domain}"
    ) as api:
        api.cookies.update(ADMIN_COOKIES)
        assert api.get(path).json() == {
            "current_version": "1.5.0-beta.1",
            "status": None,
            "manual_status": None,
            "updater_running": False,
        }
        status_file.write_text(json.dumps(status), encoding="utf-8")
        manual_status = {
            **status,
            "state": "updated",
            "current": "1.5.0-beta.1",
            "latest": "1.5.0-beta.1",
            "attempt_id": UPDATE_ATTEMPT_ID,
        }
        manual_file.write_text(json.dumps(manual_status), encoding="utf-8")
        manual_file.chmod(0o644)
        response = api.get(path)
        assert response.json() == {
            "current_version": api.get("/api/health").json()["version"],
            "status": status,
            "manual_status": manual_status,
            "updater_running": False,
        }
        for state in ("rolled_back", "rollback_failed"):
            rollback = manual_status | {"state": state}
            manual_file.write_text(json.dumps(rollback), encoding="utf-8")
            assert api.get(path).json()["manual_status"] == rollback
        manual_file.chmod(0o664)
        assert api.get(path).json()["manual_status"] is None
        manual_file.chmod(0o644)
        monkeypatch.setattr(system, "_UPDATER_UID", os.getuid() + 1)
        assert api.get(path).json()["manual_status"] is None
        monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
        for extra in [{"attempt_id": ""}, {"state": "updating"}]:
            manual_file.write_text(json.dumps(manual_status | extra), encoding="utf-8")
            assert api.get(path).json()["manual_status"] is None
        status_file.write_text("{", encoding="utf-8")
        assert api.get(path).json()["status"] is None
        status_file.unlink()
        status_file.mkdir()
        assert api.get(path).json()["status"] is None
        status_file.rmdir()
        os.mkfifo(status_file)
        assert api.get(path).json()["status"] is None
        status_file.unlink()
        target = tmp_path / "other.json"
        target.write_text(json.dumps(status), encoding="utf-8")
        status_file.symlink_to(target)
        assert api.get(path).json()["status"] is None

        status_file.unlink()
        status_file.write_text(
            json.dumps(status | {"state": "updating"}), encoding="utf-8"
        )
        with lock_file.open("wb") as lock:
            lock_file.chmod(0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert api.get(path).json()["updater_running"] is True
        observed = api.get(path).json()
        assert observed["status"]["state"] == "updating"
        assert observed["updater_running"] is False
        monkeypatch.setattr(system, "PROC_LOCKS_FILE", tmp_path / "unavailable")
        assert api.get(path).json()["updater_running"] is None


def test_php_manager_uses_audited_jobs_and_reports_available_versions(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    app = create_app(settings)
    dependency_failure = "PHP 8.4 needs libpcre2-8-0 >= 10.47, which APT could not install from the allowed sources."
    catalog = {
        "os": "Debian (bookworm)",
        "default_version": "8.2",
        "third_party_enabled": True,
        "third_party_name": "packages.sury.org",
        "third_party_needs_update": False,
        "versions": [
            {
                "version": "8.2",
                "installed": True,
                "distribution": True,
                "third_party": True,
            },
            {
                "version": "8.4",
                "installed": False,
                "distribution": False,
                "third_party": True,
            },
        ],
    }
    path = "tools/php-versions"

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            reason = (
                "Read APT source policy failed because command output exceeded 4 MiB."
            )
            fake_agent.queue_error("command_failed", reason)
            failed = await api.get(path)
            assert failed.status_code == 502
            assert failed.json() == {"code": "command_failed", "detail": reason}
            fake_agent.queue_result(catalog)
            listed = await api.get(path)
            assert listed.status_code == 200
            assert listed.json() == {**catalog, "pending_job_id": None}
            assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
                ("php.list", {}),
                ("php.list", {}),
            ]
            invalid = await api.post(
                path, json={"change": {"action": "install", "version": "../8.4"}}
            )
            assert invalid.status_code == 422
            for change in (
                {"action": "enable_source"},
                {"action": "install", "version": "8.4"},
                {"action": "set_default", "version": "8.4"},
                {"action": "remove", "version": "8.2"},
            ):
                accepted = await api.post(path, json={"change": change})
                assert accepted.status_code == 202, accepted.text
                job_id = accepted.json()["job_id"]
                assert (await api.post(path, json={"change": change})).json() == {
                    "job_id": job_id
                }
                assert (
                    await api.post(
                        path, json={"change": {"action": "remove", "version": "8.1"}}
                    )
                ).status_code == 409
                job = job_service.claim_next_job(app.state.db)
                assert job is not None and str(job.id) == job_id
                fake_agent.queue_result({"applied": True})
                outcome = await php_versions.run_job(
                    app.state.agent, app.state.db, db_path(settings.db_url), job
                )
                assert outcome.error is None
                assert fake_agent.calls[-1]["op"] == f"php.{change['action']}"
                assert fake_agent.calls[-1]["params"] == {
                    key: value for key, value in change.items() if key != "action"
                }
                job_service.finish_job(app.state.db, job.id, outcome)
                result = await api.get(f"jobs/{job_id}")
                assert result.json()["status"] == "ok"
            accepted = await api.post(
                path, json={"change": {"action": "install", "version": "8.4"}}
            )
            job_id = accepted.json()["job_id"]
            job = job_service.claim_next_job(app.state.db)
            assert job is not None and str(job.id) == job_id
            fake_agent.queue_error("command_failed", dependency_failure)
            outcome = await php_versions.run_job(
                app.state.agent, app.state.db, db_path(settings.db_url), job
            )
            job_service.finish_job(app.state.db, job.id, outcome)
            result = (await api.get(f"jobs/{job_id}")).json()
            assert result["status"] == "failed"
            assert result["error"] == dependency_failure

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        audit_rows = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "job.enqueue")
            .order_by(AuditLog.id)
        ).all()
        assert [row.details["action"] for row in audit_rows] == [
            "enable_source",
            "install",
            "set_default",
            "remove",
            "install",
        ]
        assert all(row.user_id == 1 for row in audit_rows)


def test_php_library_confirmation_requires_admin_host_role_and_csrf_and_audits_plan(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    app = create_app(settings)
    path = "tools/php-versions"
    package = {
        "name": "libpcre2-8-0",
        "architecture": "amd64",
        "current_version": "10.46",
        "new_version": "10.49",
    }
    initial = {
        "status": "needs_confirmation",
        "version": "8.4",
        "packages": [package],
        "digest": "a" * 64,
    }
    revised = {
        **initial,
        "digest": "b" * 64,
        "packages": [package | {"new_version": "10.49-2"}],
    }

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=f"https://{settings.admin_domain}/api/admin/",
            ) as api,
        ):
            confirm = {
                "action": "install",
                "version": "8.4",
                "confirmation_digest": initial["digest"],
            }
            body = {"change": confirm}
            assert (await api.post(path, json=body)).status_code == 401
            api.cookies.set(SESSION_COOKIE, "client-session")
            assert (await api.post(path, json=body)).status_code == 401
            api.cookies.update(ADMIN_COOKIES)
            assert (await api.post(path, json=body)).status_code == 403
            assert (
                await api.post(
                    path,
                    json=body,
                    headers=ADMIN_HEADERS | {"Host": settings.panel_domain},
                )
            ).status_code == 403
            assert (
                await api.post(path, json=body, headers=ADMIN_HEADERS)
            ).status_code == 409
            assert fake_agent.calls == []

            for change, response in (
                ({"action": "install", "version": "8.4"}, initial),
                (confirm, revised),
                (
                    confirm | {"confirmation_digest": revised["digest"]},
                    {"applied": True},
                ),
            ):
                accepted = await api.post(
                    path, json={"change": change}, headers=ADMIN_HEADERS
                )
                assert accepted.status_code == 202
                job = job_service.claim_next_job(app.state.db)
                assert job is not None and str(job.id) == accepted.json()["job_id"]
                fake_agent.queue_result(response)
                outcome = await php_versions.run_job(
                    app.state.agent, app.state.db, db_path(settings.db_url), job
                )
                assert fake_agent.calls[-1]["params"] == {
                    key: value for key, value in change.items() if key != "action"
                }
                job_service.finish_job(app.state.db, job.id, outcome)
                result = (await api.get(f"jobs/{job.id}")).json()
                assert result["status"] == "ok"
                assert result["result"] == response

    asyncio.run(exercise())
    with Session(app.state.db) as db:
        confirmations = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "php.confirm_library_upgrades")
            .order_by(AuditLog.id)
        ).all()
        assert [row.user_id for row in confirmations] == [1, 1]
        assert [row.details for row in confirmations] == [
            {
                "version": plan["version"],
                "digest": plan["digest"],
                "packages": plan["packages"],
            }
            for plan in (initial, revised)
        ]


@pytest.mark.parametrize("version", ["8.3", "8.4", "8.5"])
def test_php_removal_rejects_saved_and_pending_site_references_and_preserves_agent_error(
    settings: Settings, fake_agent: FakeAgent, version: str
) -> None:
    app = create_app(settings)
    with Session(app.state.db) as db, db.begin():
        site = db.scalars(select(Site)).one()
        site.pending_operation = {"action": "set_php", "php": "8.4"}
    expected = (
        "PHP-FPM is in use by phpMyAdmin."
        if version == "8.5"
        else "This PHP version is used by a site or a pending PHP change."
    )

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            accepted = await api.post(
                "tools/php-versions",
                json={"change": {"action": "remove", "version": version}},
            )
            assert accepted.status_code == 202
            job = job_service.claim_next_job(app.state.db)
            assert job is not None
            if version == "8.5":
                fake_agent.queue_error("conflict", expected)
            outcome = await php_versions.run_job(
                app.state.agent, app.state.db, db_path(settings.db_url), job
            )
            assert outcome.error == expected
            job_service.finish_job(app.state.db, job.id, outcome)
            assert (await api.get(f"jobs/{job.id}")).json()["error"] == expected

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == (
        ["php.remove"] if version == "8.5" else []
    )


def test_client_php_selector_uses_only_the_installed_versions_and_default(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    fake_agent.queue_result(
        {
            "distro": "Debian",
            "kernel": None,
            "uptime_seconds": None,
            "load": None,
            "memory": None,
            "disk": None,
            "php_versions": ["8.2", "8.4"],
            "php_default": "8.2",
            "version": "dev",
            "health": {"status": "ok", "recovery_errors": []},
        }
    )

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.panel_domain}",
            ) as api,
        ):
            path = "/api/client/sites/php-versions"
            assert (await api.get(path)).status_code == 401
            api.cookies.set(SESSION_COOKIE, "client-session")
            assert (await api.get(path)).json() == {
                "versions": ["8.2", "8.4"],
                "default_version": "8.2",
            }

    asyncio.run(exercise())


def test_firewall_stages_confirms_and_unbans_with_audit(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    policy = {
        "enabled": True,
        "default_drop": True,
        "tcp_ports": [22, 80, 443],
        "allow": ["2001:db8::/48"],
        "deny": ["198.51.100.0/24"],
        "brute_force": True,
    }
    status = {
        "policy": policy,
        "revision": 3,
        "protected_ip": "203.0.113.9",
        "pending": None,
        "bans": [{"ip": "198.51.100.11", "source": "ssh", "expires_at": 2000}],
    }
    pending = {
        "policy": policy,
        "protected_ip": "203.0.113.9",
        "expires_at": 2000,
        "remaining_seconds": 90,
    }
    fake_agent.queue_result(status)
    fake_agent.queue_result({**status, "revision": 4, "pending": pending})
    fake_agent.queue_result({**status, "revision": 5})
    fake_agent.queue_result({**status, "revision": 5, "bans": []})
    fake_agent.queue_error(
        "conflict", "Firewall settings changed. Refresh and try again."
    )

    async def exercise() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app, client=("203.0.113.9", 50000)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS
                | {"X-Real-IP": "192.0.2.99", "X-Lpanel-Ingress-IP": "192.0.2.98"},
            ) as api,
        ):
            current = await api.get("firewall")
            assert current.json() == status
            assert current.headers["cache-control"] == "no-store"
            body = {"revision": 3, "policy": {**policy, "deny": ["198.51.100.42/24"]}}
            assert (
                await api.put("firewall", json={**body, "access": {}})
            ).status_code == 422
            assert (
                await api.put(
                    "firewall",
                    json={
                        **body,
                        "policy": {**policy, "deny": ["10.0.0.1; flush ruleset"]},
                    },
                )
            ).status_code == 422
            assert (await api.put("firewall", json=body)).json()["pending"] == pending
            assert (await api.post("firewall/confirm", json={"revision": 4})).json()[
                "pending"
            ] is None
            assert (
                await api.post("firewall/unban", json={"ip": "198.51.100.11"})
            ).json()["bans"] == []
            assert (
                await api.post("firewall/cancel", json={"revision": 4})
            ).status_code == 409

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "firewall.status",
        "firewall.stage",
        "firewall.confirm",
        "firewall.unban",
        "firewall.cancel",
    ]
    assert fake_agent.calls[1]["params"] == {
        "revision": 3,
        "policy": policy,
        "access": {"client_ip": "203.0.113.9", "ingress_ip": "203.0.113.9"},
    }
    with Session(create_db_engine(settings.db_url)) as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.action, row.target, row.user_id) for row in rows] == [
            ("firewall.stage", "panel", 1),
            ("firewall.confirm", "panel", 1),
            ("firewall.unban", "198.51.100.11", 1),
            ("firewall.cancel", "panel", 1),
        ]


def test_firewall_accepts_the_ingress_peer_only_from_the_proxy_socket(
    settings: Settings, fake_agent: FakeAgent, tmp_path: Path
) -> None:
    socket = tmp_path / "proxy.sock"
    config = settings.model_copy(update={"api_proxy_socket": socket})
    app = create_app(config)
    fake_agent.queue_error("conflict", "No pending change.")

    async def proxy(scope: Scope, receive: Receive, send: Send) -> None:
        await app(
            {**scope, "server": (str(socket), None), "client": None}, receive, send
        )

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=proxy),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS | {"X-Real-IP": "192.0.2.3"},
            ) as api,
        ):
            no_peer = await api.post("firewall/confirm", json={"revision": 1})
            assert no_peer.status_code == 409
            assert "could not verify" in no_peer.json()["detail"]
            result = await api.post(
                "firewall/confirm",
                json={"revision": 1},
                headers={"X-Lpanel-Ingress-IP": "2001:db8::2"},
            )
            assert result.json()["detail"] == "No pending change."

    asyncio.run(exercise())
    assert [call["params"] for call in fake_agent.calls] == [
        {
            "revision": 1,
            "access": {"client_ip": "192.0.2.3", "ingress_ip": "2001:db8::2"},
        }
    ]
