import asyncio

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import BASE, ORIGIN, assign_domain, headers
from test_client_api import app as app  # noqa: PLC0414 - pytest fixture re-export

from lpanel.models import AuditLog, Job
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import app_store, client_budgets, jobs

PATH = "/api/admin/app-store"
ADMIN = "https://admin.example.test"


def test_admin_host_role_csrf_license_and_audited_job(app: FastAPI) -> None:
    body: dict[str, str | int] = {
        "action": "install",
        "app": "ghost",
        "domain": "Blog.example.test",
    }
    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    wrong_host = TestClient(app, base_url=ORIGIN, headers=headers("admin"))
    client = TestClient(app, base_url=ADMIN, headers=headers())
    assert wrong_host.post(PATH, json=body).status_code == 403
    assert client.post(PATH, json=body).status_code == 401
    assert wrong_host.get(f"{PATH}/ghost/logs").status_code == 403
    assert client.get(f"{PATH}/ghost/logs").status_code == 401
    assert admin.post(PATH, json=body, headers={CSRF_HEADER: ""}).status_code == 403
    assert admin.post(PATH, json={**body, "image": "other.test/app"}).status_code == 422
    assert admin.post(PATH, json={**body, "volume_mib": 127}).status_code == 422
    assert admin.post(PATH, json={**body, "volume_mib": 16_385}).status_code == 422
    body["volume_mib"] = 384
    assert (
        admin.post(PATH, json={**body, "domain": "admin.example.test"}).status_code
        == 422
    )

    app.state.license.dev = False
    assert admin.post(PATH, json=body).json()["code"] == "license_restricted"
    app.state.license.dev = True

    response = admin.post(PATH, json=body)
    assert response.status_code == 202, response.text
    assert admin.post(PATH, json=body).json() == response.json()
    assert admin.post(PATH, json={"action": "enable"}).status_code == 409
    with Session(app.state.db) as db:
        job = db.get_one(Job, int(response.json()["job_id"]))
        assert job.kind == app_store.KIND
        assert job.params == {**body, "domain": "blog.example.test"}
        entry = db.scalar(select(AuditLog).where(AuditLog.target == f"job:{job.id}"))
        assert entry is not None
        assert entry.user_id == 3
        assert entry.details == job.params


def test_worker_dispatch_and_admin_only_setup_and_logs(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ADMIN,
                headers=headers("admin"),
            ) as client,
        ):
            response = await client.post(PATH, json={"action": "enable"})
            assert response.status_code == 202
            with Session(app.state.db) as db:
                job = db.get_one(Job, int(response.json()["job_id"]))
                fake_agent.queue_result({"applied": True})
                assert (await app_store.run_job(app.state.agent, job)).error is None

            fake_agent.queue_result({"enabled": False, "entries": []})
            status = await client.get(PATH)
            assert status.json()["pending_job_id"] == response.json()["job_id"]

            setup_path = f"{PATH}/ghost/setup"
            blocked = await client.post(setup_path, headers={CSRF_HEADER: ""})
            assert blocked.status_code == 403
            fake_agent.queue_result(
                {"username": "setup", "password": "fixture-password"}
            )
            setup = await client.post(setup_path)
            assert setup.status_code == 200
            assert setup.headers["Cache-Control"] == "no-store"
            assert setup.json() == {"username": "setup", "password": "fixture-password"}

            fake_agent.queue_result({"text": "app log entry"})
            logs = await client.get(f"{PATH}/ghost/logs")
            assert logs.status_code == 200
            assert logs.json() == {"text": "app log entry"}
            assert logs.headers["Cache-Control"] == "no-store"
            assert [call["params"] for call in fake_agent.calls] == [
                {"action": "enable"},
                {"action": "status"},
                {"action": "setup", "app": "ghost"},
                {"action": "logs", "app": "ghost"},
            ]
            with Session(app.state.db) as db:
                audit = db.scalar(
                    select(AuditLog).where(
                        AuditLog.action == "app_store.setup_credentials"
                    )
                )
                assert audit is not None and audit.user_id == 3
                assert audit.details == {}

    asyncio.run(exercise())


def test_app_store_domain_reservation_covers_queued_install_and_live_deployment(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(client_budgets.LIMITS, "sites", ((60, 16),))
    domain = "blog.stores.test"
    related = (domain, "stores.test", "child." + domain)
    for name in related:
        assign_domain(app, name)

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ADMIN,
                headers=headers("admin"),
            ) as admin,
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as alice,
        ):

            async def finish_change() -> None:
                engine = app.state.db
                job = jobs.claim_next_job(engine, include_kind=app_store.KIND)
                assert job is not None
                jobs.finish_job(
                    engine, job.id, await app_store.run_job(app.state.agent, job)
                )

            async def assert_client_blocked() -> None:
                for name in related:
                    fake_agent.queue_result({"php": "8.3"})
                    response = await alice.post(
                        f"{BASE}/sites", json={"account_id": 1, "domain": name}
                    )
                    assert response.status_code == 409, response.text
                    assert "app store domain" in response.json()["detail"]

            install = {"action": "install", "app": "ghost", "domain": domain}
            for name in ("example.test", "child.bob.example.test"):
                response = await admin.post(PATH, json={**install, "domain": name})
                assert response.status_code == 409, response.text
            assert (await admin.post(PATH, json=install)).status_code == 202
            await assert_client_blocked()
            fake_agent.queue_result({"applied": True})
            await finish_change()
            await assert_client_blocked()

            remove = {"action": "remove", "app": "ghost"}
            assert (await admin.post(PATH, json=remove)).status_code == 202
            await assert_client_blocked()
            fake_agent.queue_error("command_failed", "Backup failed")
            await finish_change()
            await assert_client_blocked()

            assert (await admin.post(PATH, json=remove)).status_code == 202
            fake_agent.queue_result({"applied": True})
            await finish_change()
            fake_agent.queue_result({"php": "8.3"})
            fake_agent.queue_result({"docroot": "/fixture"})
            response = await alice.post(
                f"{BASE}/sites", json={"account_id": 1, "domain": related[2]}
            )
            assert response.status_code == 201, response.text

    asyncio.run(exercise())


def test_failed_install_releases_domain_only_after_agent_confirms_absence(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ADMIN,
                headers=headers("admin"),
            ) as admin,
            AsyncClient(
                transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
            ) as alice,
        ):
            for domain, verified in [
                ("uncertain.stores.test", False),
                ("retry.stores.test", False),
                ("retry.stores.test", True),
            ]:
                assign_domain(app, domain)
                response = await admin.post(
                    PATH, json={"action": "install", "app": "ghost", "domain": domain}
                )
                assert response.status_code == 202, response.text
                engine = app.state.db
                job = jobs.claim_next_job(engine, include_kind=app_store.KIND)
                assert job is not None
                fake_agent.queue_error("command_failed", "Install failed")
                if verified:
                    fake_agent.queue_result({"domain": None})
                else:
                    fake_agent.queue_error(
                        "internal", "Publication state could not be read"
                    )
                jobs.finish_job(
                    engine, job.id, await app_store.run_job(app.state.agent, job)
                )
                fake_agent.queue_result({"php": "8.3"})
                if verified:
                    fake_agent.queue_result({"docroot": "/fixture"})
                response = await alice.post(
                    f"{BASE}/sites", json={"account_id": 1, "domain": domain}
                )
                assert response.status_code == (201 if verified else 409), response.text

    asyncio.run(exercise())
