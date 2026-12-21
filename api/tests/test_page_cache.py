import asyncio
from pathlib import Path
from typing import Literal

import pytest
import test_client_api
from conftest import AgentReply, FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.types import Receive, Scope, Send
from test_client_api import ORIGIN, headers

from lpanel.main import create_app
from lpanel.models import Account, AuditLog, Plan, Site
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services.page_cache import _reconcile_capacity
from lpanel.services.system import _rebuild_chunks

app = test_client_api.app
SITE = "/api/client/sites/2/page-cache"
ADMIN_SITE = "/api/admin/sites/2/page-cache"
LOCAL = "/api/internal/page-cache/purge"


def test_page_cache_checks_owner_admin_host_and_csrf(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers("alice"))
    assert alice.get(SITE).status_code == 404
    assert alice.put(SITE, json={"enabled": True}).status_code == 404
    assert alice.post(f"{SITE}/purge", json={}).status_code == 404
    assert alice.get(f"{SITE}/wordpress-helper").status_code == 404
    assert (
        alice.put(
            ADMIN_SITE, json={"enabled": True}, headers=headers("admin")
        ).status_code
        == 403
    )
    without_csrf = headers("bob")
    del without_csrf[CSRF_HEADER]
    bob = TestClient(app, base_url=ORIGIN, headers=without_csrf)
    assert bob.put(SITE, json={"enabled": True}).status_code == 403
    assert bob.post(f"{SITE}/purge", json={}).status_code == 403
    assert fake_agent.calls == []


def test_page_cache_toggle_purge_and_rebuild(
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
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin,
        ):
            assert (await bob.get(SITE)).json()["enabled"] is False
            fake_agent.queue_result({"size_mb": 25})
            enabled = await bob.put(SITE, json={"enabled": True, "wordpress": True})
            assert enabled.status_code == 200, enabled.text
            assert enabled.json()["size_mb"] == 25
            assert enabled.json()["wordpress"] is True
            assert enabled.json()["pending"] is False
            assert fake_agent.calls[-1]["op"] == "site.configure_page_cache"
            assert fake_agent.calls[-1]["params"]["user"] == "bob"
            with Session(app.state.db) as db:
                state = _rebuild_chunks(db)[0]["sites"]
                assert state[0]["page_cache_mb"] == 25
                assert state[0]["page_cache_wordpress"] is True

            for url in [
                "https://alice.example.test/",
                "/cart?x=1",
                "/" + "a" * 1024,
                "//bob.example.test/",
            ]:
                assert (
                    await bob.post(f"{SITE}/purge", json={"url": url})
                ).status_code == 422
            fake_agent.queue_result({"purged": True})
            assert (
                await bob.post(
                    f"{SITE}/purge", json={"url": "https://bob.example.test/news/"}
                )
            ).status_code == 204
            assert fake_agent.calls[-1]["params"]["path"] == "/news/"
            fake_agent.queue_result({"purged": True})
            assert (await admin.post(f"{ADMIN_SITE}/purge", json={})).status_code == 204
            assert fake_agent.calls[-1]["params"]["path"] is None

            helper = await bob.get(f"{SITE}/wordpress-helper")
            assert helper.status_code == 200
            assert "attachment" in helper.headers["content-disposition"]
            assert "no-store" in helper.headers["cache-control"]
            assert "/run/lpanel-page-cache.sock" in helper.text
            assert "__LPANEL_PURGE_TOKEN__" not in helper.text

            fake_agent.queue_result({"size_mb": 0})
            assert (await admin.put(ADMIN_SITE, json={"enabled": False})).json()[
                "enabled"
            ] is False
            assert (await bob.get(f"{SITE}/wordpress-helper")).status_code == 409
            with Session(app.state.db) as db:
                assert db.get_one(Site, 2).page_cache_token_id is None
                assert {
                    entry.user_id
                    for entry in db.scalars(
                        select(AuditLog).where(
                            AuditLog.action == "site.purge_page_cache"
                        )
                    )
                } == {2, 3}

    asyncio.run(scenario())


def prepare_plan_change(app: FastAPI, *, suspended: bool = False) -> None:
    with Session(app.state.db) as db, db.begin():
        db.get_one(Site, 2).page_cache_enabled = True
        db.get_one(Site, 2).page_cache_token_id = "b" * 32
        plan = db.get_one(Plan, 1)
        db.add(
            Plan(
                id=2,
                slug="small",
                name="Small",
                description="",
                price_cents=plan.price_cents,
                currency=plan.currency,
                period=plan.period,
                disk_mb=200,
                bandwidth_gb=plan.bandwidth_gb,
                max_sites=plan.max_sites,
                max_databases=plan.max_databases,
                max_db_user_connections=plan.max_db_user_connections,
            )
        )
        if suspended:
            db.get_one(Account, 2).status = "suspended"


@pytest.mark.parametrize("change", ["edit_plan", "assign_plan"])
def test_downgrade_commits_before_reconciliation(
    app: FastAPI, fake_agent: FakeAgent, change: Literal["edit_plan", "assign_plan"]
) -> None:
    prepare_plan_change(app, suspended=change == "assign_plan")

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin,
        ):
            if change == "edit_plan":
                response = await admin.patch(
                    "/api/admin/plans/1", json={"disk_mb": 200, "revision": 0}
                )
            else:
                response = await admin.patch(
                    "/api/admin/accounts/2", json={"plan_id": 2}
                )
            assert response.status_code == 200, response.text
            assert fake_agent.calls == []

            async def quota_reply() -> AgentReply:
                with Session(app.state.db) as db:
                    disk = 200 if change == "edit_plan" else 512
                    assert db.get_one(Plan, 1).disk_mb == disk
                    assert db.get_one(Account, 2).plan_id == (
                        2 if change == "assign_plan" else 1
                    )
                with Session(app.state.db) as db:
                    assert _rebuild_chunks(db)[0]["sites"][0]["page_cache_mb"] == 10
                return {"ok": True, "result": {"applied": True}}

            fake_agent.queue_response(quota_reply())
            await reconcile_capacity(app)
            assert len(fake_agent.calls) == 1
            assert fake_agent.calls[0]["op"] == "system.rebuild"
            assert fake_agent.calls[0]["params"]["page_cache_only"] is True
            assert fake_agent.calls[0]["params"]["sites"][0]["page_cache_mb"] == 10
            state = (await admin.get(ADMIN_SITE)).json()
            assert state["size_mb"] == 10
            assert state["error"] is None
            assert state["pending"] is False
            with Session(app.state.db) as db:
                assert db.get_one(Site, 2).page_cache_token_id == "b" * 32

    asyncio.run(scenario())


async def reconcile_capacity(app: FastAPI) -> None:
    await asyncio.to_thread(
        _reconcile_capacity,
        app.state.db,
        app.state.agent,
        Path(app.state.settings.db_url.removeprefix("sqlite:///")),
        lambda: False,
    )


def test_rejected_plan_edit_leaves_live_cache_and_desired_capacity_unchanged(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    prepare_plan_change(app)
    with TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    ) as admin:
        response = admin.patch(
            "/api/admin/plans/1", json={"disk_mb": 200, "revision": 999}
        )
        assert response.status_code == 409
        assert admin.get(ADMIN_SITE).json()["size_mb"] == 25
    assert fake_agent.calls == []


def test_failed_resize_is_visible_per_site_and_retry_uses_latest_plan(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    prepare_plan_change(app)
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).disk_mb = 200
        db.add(
            Site(
                id=3,
                account_id=2,
                domain="other.example.test",
                php_version="8.3",
                page_cache_enabled=True,
            )
        )

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin,
        ):

            async def reject_resize() -> AgentReply:
                return {
                    "ok": False,
                    "error": {
                        "code": "config_test_failed",
                        "message": "nginx rejected the resize",
                    },
                }

            fake_agent.queue_response(reject_resize())
            await reconcile_capacity(app)
            assert len(fake_agent.calls) == 1
            first = fake_agent.calls[0]["params"]["sites"]
            assert [item["page_cache_mb"] for item in first] == [10, 10]
            for endpoint in [ADMIN_SITE, "/api/admin/sites/3/page-cache"]:
                failed = (await admin.get(endpoint)).json()
                assert failed["pending"] and failed["error"]
                assert failed["size_mb"] == 10

            res = await admin.patch(
                "/api/admin/plans/1", json={"disk_mb": 300, "revision": 0}
            )
            assert res.status_code == 200, res.text
            assert len(fake_agent.calls) == 1
            fake_agent.queue_result({"applied": True})
            await reconcile_capacity(app)
            retry = fake_agent.calls[1]["params"]["sites"]
            assert [item["page_cache_mb"] for item in retry] == [15, 15]
            retried = (await admin.get(ADMIN_SITE)).json()
            assert retried["size_mb"] == 15
            assert not retried["pending"] and retried["error"] is None

    asyncio.run(scenario())


def test_wordpress_purge_requires_local_ingress_and_a_site_credential(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    socket = Path("/run/lpanel-api/proxy.sock")
    settings = app.state.settings.model_copy(update={"api_proxy_socket": socket})
    served = create_app(settings)
    with Session(app.state.db) as db, db.begin():
        db.add(
            Site(
                id=1,
                account_id=1,
                domain="alice.example.test",
                php_version="8.3",
                page_cache_enabled=True,
                page_cache_token_id="1" * 32,
            )
        )
        bob_site = db.get_one(Site, 2)
        bob_site.page_cache_enabled = True
        bob_site.page_cache_token_id = "2" * 32
    bob = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    helper = bob.get(f"{SITE}/wordpress-helper")
    assert helper.status_code == 200
    authorization = helper.text.split("'Authorization: ", 1)[1].split("'", 1)[0]
    local = {
        "X-Real-IP": "127.0.0.1",
        "X-Lpanel-Page-Cache-Local": "1",
        "Authorization": authorization,
    }

    async def unix(scope: Scope, receive: Receive, send: Send) -> None:
        await served(
            {**scope, "server": (str(socket), None), "client": None}, receive, send
        )

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=served), base_url=ORIGIN
            ) as internet,
            AsyncClient(
                transport=ASGITransport(app=unix), base_url="http://localhost"
            ) as proxy,
        ):
            assert (
                await internet.post(LOCAL, json={"site_id": 2}, headers=local)
            ).status_code == 403
            public = {**local, "X-Real-IP": "192.0.2.1"}
            assert (
                await proxy.post(LOCAL, json={"site_id": 2}, headers=public)
            ).status_code == 404
            assert (
                await proxy.post(LOCAL, json={"site_id": 1}, headers=local)
            ).status_code == 403
            assert fake_agent.calls == []
            fake_agent.queue_result({"purged": True})
            accepted = await proxy.post(
                LOCAL, json={"site_id": 2, "url": "/news/"}, headers=local
            )
            assert accepted.status_code == 204, accepted.text
            assert fake_agent.calls[-1]["params"]["user"] == "bob"
            assert fake_agent.calls[-1]["params"]["path"] == "/news/"
            with Session(app.state.db) as db:
                row = db.scalar(
                    select(AuditLog).where(AuditLog.action == "site.purge_page_cache")
                )
                assert (
                    row is not None
                    and row.user_id is None
                    and row.details["source"] == "wordpress"
                )
            # A newly enabled or recreated site can have the same numeric ID.
            with Session(app.state.db) as db, db.begin():
                db.get_one(Site, 2).page_cache_token_id = "a" * 32
            assert (
                await proxy.post(LOCAL, json={"site_id": 2}, headers=local)
            ).status_code == 403
            assert len(fake_agent.calls) == 1

    asyncio.run(scenario())
