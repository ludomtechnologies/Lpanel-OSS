import asyncio
from pathlib import Path

import pytest
import test_client_api
from conftest import AgentReply, FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers

from lpanel.agent import AgentClient
from lpanel.db import db_path
from lpanel.models import Account, AuditLog, Job, Plan, Setting
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import accounts, images, jobs, sites, wordpress

app = test_client_api.app
SITE = "/api/client/sites/2/images"


def test_image_routes_scope_csrf_and_parameters(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers("alice"))
    assert alice.get(SITE).status_code == 404
    assert alice.post(SITE, json={"dry_run": True, "webp": False}).status_code == 404
    assert alice.put(f"{SITE}/webp", json={"enabled": True}).status_code == 404

    bob_headers = headers("bob")
    del bob_headers[CSRF_HEADER]
    bob = TestClient(app, base_url=ORIGIN, headers=bob_headers)
    assert bob.post(SITE, json={"dry_run": True, "webp": False}).status_code == 403
    assert bob.put(f"{SITE}/webp", json={"enabled": True}).status_code == 403
    for invalid in ({"path": "../another-site"}, {"offset": -1}, {"offset": 2**32}):
        assert (
            bob.post(
                SITE,
                headers=headers("bob"),
                json={"dry_run": True, "webp": False, **invalid},
            ).status_code
            == 422
        )
    assert fake_agent.calls == []


def test_image_jobs_use_verified_site_identity_and_publish_results(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as bob,
        ):
            path = db_path(app.state.settings.db_url)
            state: dict[str, JsonValue] = {
                "available": True,
                "webp_enabled": False,
                "account_uid": 1002,
            }

            async def locked_reply(result: dict[str, JsonValue]) -> AgentReply:
                with (
                    Session(app.state.db) as db,
                    pytest.raises(accounts.AccountConflict),
                    sites.lock_site(db, path, 2),
                ):
                    pytest.fail("Image dispatch released its site lifecycle lock")
                return {"ok": True, "result": result}

            fake_agent.queue_response(locked_reply(state))
            assert (await bob.get(SITE)).json() == {
                "available": True,
                "webp_enabled": False,
            }
            options = {"dry_run": True, "webp": True, "offset": 10}
            accepted = await bob.post(SITE, json=options)
            assert accepted.status_code == 202, accepted.text
            job_id = int(accepted.json()["job_id"])
            assert (await bob.post(SITE, json=options)).json() == accepted.json()
            assert (
                await bob.put(f"{SITE}/webp", json={"enabled": True})
            ).status_code == 409
            summary: dict[str, JsonValue] = {
                "dry_run": True,
                "examined": 3,
                "optimized": 2,
                "skipped": 0,
                "webp": 2,
                "saved_bytes": 2048,
                "webp_bytes": 1024,
                "partial": False,
                "originals": None,
                "next_offset": None,
            }
            fake_agent.queue_response(locked_reply(state))
            fake_agent.queue_response(locked_reply(summary))
            with Session(app.state.db) as db:
                job = db.get_one(Job, job_id)
                assert job.kind == images.KIND
                job.status = "running"
                db.commit()
                outcome = await images.run_job(app.state.db, app.state.agent, path, job)
                assert outcome == jobs.JobOutcome(result=summary)
                audit = db.scalar(
                    select(AuditLog).where(AuditLog.target == f"job:{job_id}")
                )
                assert audit is not None and audit.details["dry_run"] is True
            assert fake_agent.calls[-1]["op"] == "site.optimize_images"
            assert fake_agent.calls[-1]["params"] == {
                "user": "bob",
                "domain": "bob.example.test",
                "account_uid": 1002,
                **options,
            }
            jobs.finish_job(app.state.db, job_id, outcome)
            assert (await bob.get(f"/api/client/jobs/{job_id}")).json()[
                "result"
            ] == summary
            webp = await bob.put(f"{SITE}/webp", json={"enabled": True})
            assert webp.status_code == 202
            fake_agent.queue_response(locked_reply(state))
            fake_agent.queue_response(
                locked_reply({"available": True, "webp_enabled": True})
            )
            with Session(app.state.db) as db:
                job = db.get_one(Job, int(webp.json()["job_id"]))
                assert (
                    await images.run_job(app.state.db, app.state.agent, path, job)
                ).error is None
            assert fake_agent.calls[-1]["op"] == "site.configure_webp"
            assert fake_agent.calls[-1]["params"] == {
                "user": "bob",
                "domain": "bob.example.test",
                "account_uid": 1002,
                "enabled": True,
            }

    asyncio.run(scenario())


def test_queued_images_are_not_dispatched_after_ownership_changes(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    bob = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    queued = bob.post(SITE, json={"dry_run": False, "webp": True})
    assert queued.status_code == 202
    with Session(app.state.db) as db, db.begin():
        account = db.get_one(Account, 2)
        account.owner_user_id = db.get_one(Account, 1).owner_user_id
    with Session(app.state.db) as db:
        job = db.get_one(Job, int(queued.json()["job_id"]))
        path = db_path(app.state.settings.db_url)
        result = asyncio.run(images.run_job(app.state.db, app.state.agent, path, job))
    assert result.error == "Site not found."
    assert fake_agent.calls == []


def test_wordpress_redis_enable_checks_plan_and_other_actions_remain_available(
    app: FastAPI,
    fake_agent: FakeAgent,
) -> None:
    wordpress_url = "/api/client/sites/2/wordpress"
    client = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    installation = "a" * 32
    enable = {
        "installation_id": installation,
        "change": {"action": "object_cache_enable"},
    }
    assert client.post(wordpress_url, json=enable).status_code == 409
    with Session(app.state.db) as db, db.begin():
        db.add(Setting(key="redis_enabled", value=True))
        db.get_one(Plan, 1).allow_redis = False
    assert client.post(wordpress_url, json=enable).status_code == 409
    assert (
        TestClient(app, base_url=ORIGIN, headers=headers("alice"))
        .post(wordpress_url, json=enable)
        .status_code
        == 404
    )

    for action in ("object_cache_disable", "object_cache_flush", "object_cache_enable"):
        if action == "object_cache_enable":
            with Session(app.state.db) as db, db.begin():
                db.get_one(Plan, 1).allow_redis = True
        body = {"installation_id": installation, "change": {"action": action}}
        response = client.post(wordpress_url, json=body)
        assert response.status_code == 202, response.text
        job_id = int(response.json()["id"])

        async def execute(job_id: int, action: str) -> None:
            async with fake_agent.serve():
                fake_agent.queue_result({"changed": True})
                with Session(app.state.db) as db:
                    job = db.get_one(Job, job_id)
                    job.status = "running"
                    db.commit()
                    assert await wordpress.run_job(
                        app.state.db, AgentClient(Path(fake_agent.socket_path)), job
                    ) == {"changed": True}
                assert fake_agent.calls[-1]["op"] == "wordpress.manage"
                assert fake_agent.calls[-1]["params"]["change"] == {"action": action}

        asyncio.run(execute(job_id, action))
        jobs.finish_job(app.state.db, job_id, jobs.JobOutcome(result={"changed": True}))
