import asyncio
from time import monotonic_ns
from uuid import UUID

import pytest
import test_client_api
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers

from lpanel.agent import AgentClient
from lpanel.models import AuditLog, Site
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import hosted_config, jobs, waf
from lpanel.services.system import _rebuild_chunks

app = test_client_api.app
ADMIN = "https://admin.example.test"
COMPONENT = "/api/admin/tools/waf"
SITE = "/api/client/sites/2/waf"
LOG_ID = UUID("9fd2e918-3531-47e8-8bad-93e512cb9715")
SETTINGS = {
    "mode": "detection_only",
    "paranoia_level": 3,
    "exclusions": [920350, 941320],
}
POLICY = {**SETTINGS, "log_id": LOG_ID.hex}


def test_waf_routes_enforce_host_role_ownership_and_csrf(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers("alice"))
    for path in [SITE, f"{SITE}/audit"]:
        assert alice.get(path).status_code == 404
    assert alice.put(SITE, json=SETTINGS).status_code == 404
    assert alice.get(COMPONENT, headers=headers("admin")).status_code == 403
    assert (
        alice.post(f"{COMPONENT}/enable", headers=headers("admin")).status_code == 403
    )

    admin_host = TestClient(app, base_url=ADMIN)
    assert admin_host.get(COMPONENT, headers=headers("alice")).status_code == 401
    assert (
        admin_host.post(f"{COMPONENT}/enable", headers=headers("alice")).status_code
        == 401
    )
    for token, origin, path, method in [
        ("admin", ADMIN, f"{COMPONENT}/enable", "POST"),
        ("bob", ORIGIN, SITE, "PUT"),
    ]:
        no_csrf = headers(token)
        del no_csrf[CSRF_HEADER]
        panel = TestClient(app, base_url=origin, headers=no_csrf)
        assert panel.request(method, path, json=SETTINGS).status_code == 403

    bob = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    for invalid in [
        {**SETTINGS, "paranoia_level": 5},
        {**SETTINGS, "exclusions": [920350, 920350]},
        {**SETTINGS, "exclusions": ["920350"]},
        {**SETTINGS, "log_id": "other"},
    ]:
        assert bob.put(SITE, json=invalid).status_code == 422
    assert fake_agent.calls == []


def test_admin_enable_is_a_deduplicated_audited_job(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ADMIN,
                headers=headers("admin"),
            ) as panel,
        ):
            fake_agent.queue_result({"enabled": False, "unavailable_reason": None})
            assert (await panel.get(COMPONENT)).json() == {
                "enabled": False,
                "pending_job_id": None,
                "unavailable_reason": None,
            }
            queued = await panel.post(f"{COMPONENT}/enable")
            assert queued.status_code == 202, queued.text
            job_id = queued.json()["job_id"]
            assert (await panel.post(f"{COMPONENT}/enable")).json()["job_id"] == job_id
            assert (await panel.get(COMPONENT)).json()["pending_job_id"] == job_id
            job = jobs.claim_next_job(app.state.db, include_kind=waf.ENABLE)
            assert job is not None
            fake_agent.queue_result({"enabled": True})
            outcome = await waf.run_enable(AgentClient(fake_agent.socket_path), job)
            jobs.finish_job(app.state.db, job.id, outcome)
            assert outcome.error is None
            assert fake_agent.calls[-1]["op"] == waf.ENABLE
            assert fake_agent.calls[-1]["params"] == {}
            fake_agent.queue_result({"enabled": True, "unavailable_reason": None})
            assert (await panel.get(COMPONENT)).json() == {
                "enabled": True,
                "pending_job_id": None,
                "unavailable_reason": None,
            }
            with Session(app.state.db) as db:
                entry = db.scalar(
                    select(AuditLog).where(
                        AuditLog.action == "job.enqueue",
                        AuditLog.target == f"job:{job_id}",
                    )
                )
                assert entry is not None and entry.user_id == 3

    asyncio.run(scenario())


def test_site_waf_saves_desired_policy_and_recovers_an_uncertain_reply(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(waf, "uuid4", lambda: LOG_ID)

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
        ):
            fake_agent.queue_result({"enabled": False, "policy": None})
            assert (await panel.put(SITE, json=SETTINGS)).status_code == 409
            fake_agent.queue_result({"enabled": False, "policy": None})
            assert (
                await panel.put(SITE, json={**SETTINGS, "mode": "off"})
            ).status_code == 409
            fake_agent.queue_result({"enabled": True, "policy": None})
            fake_agent.queue_result({"enabled": True, "policy": POLICY})
            changed = await panel.put(
                SITE, json={**SETTINGS, "exclusions": [941320, 920350]}
            )
            assert changed.status_code == 200, changed.text
            assert changed.json() == {
                "enabled": True,
                "settings": SETTINGS,
                "inactive_reason": None,
            }
            sent = fake_agent.calls[-1]["params"].copy()
            assert isinstance(sent.pop("dispatch_deadline_ns"), int)
            assert sent == {
                "user": "bob",
                "domain": "bob.example.test",
                "policy": POLICY,
            }
            with Session(app.state.db) as db:
                site = db.get(Site, 2)
                assert site is not None
                assert site.waf == POLICY and site.pending_waf is None
                entry = db.scalar(
                    select(AuditLog).where(AuditLog.action == "site.waf.update")
                )
                assert entry is not None and entry.user_id == 2

            reason = "WAF inactive: storage missing"
            fake_agent.queue_result(
                {"enabled": True, "policy": POLICY, "inactive_reason": reason}
            )
            status = await panel.get(SITE)
            assert status.status_code == 200, status.text
            assert status.json() == {
                "enabled": True,
                "settings": SETTINGS,
                "inactive_reason": reason,
            }

            turned_off = {**POLICY, "mode": "off"}
            fake_agent.queue_result({"enabled": True, "policy": POLICY})
            fake_agent.queue_result(
                {"enabled": True}
            )  # Parser cannot confirm the change.
            assert (
                await panel.put(SITE, json={**SETTINGS, "mode": "off"})
            ).status_code == 502
            with Session(app.state.db) as db:
                site = db.get(Site, 2)
                assert (
                    site is not None
                    and site.waf == POLICY
                    and site.pending_waf == turned_off
                )

            # The cutoff deliberately blocks other config work while the
            # outcome of an interrupted call may still change.
            assert (await panel.get(SITE)).status_code == 409
            monkeypatch.setattr(
                hosted_config, "monotonic_ns", lambda: monotonic_ns() + 40_000_000_000
            )
            fake_agent.queue_result({"enabled": True, "policy": turned_off})
            assert (await panel.get(SITE)).json()["settings"]["mode"] == "off"
            fake_agent.queue_result({"enabled": True, "policy": turned_off})
            fake_agent.queue_result({"enabled": True, "policy": turned_off})
            repeated = await panel.put(SITE, json={**SETTINGS, "mode": "off"})
            assert repeated.status_code == 200, repeated.text
            assert fake_agent.calls[-1]["op"] == "site.set_waf"
            assert fake_agent.calls[-1]["params"]["policy"] == turned_off
            with Session(app.state.db) as db:
                assert any(
                    row["waf"] == turned_off
                    for chunk in _rebuild_chunks(db)
                    for row in chunk["sites"]
                )

            event = {
                "time": "Thu Dec  3 18:53:09 2026",
                "client_ip": "192.0.2.1",
                "method": "POST",
                "path": "/checkout",
                "status": 403,
                "rule_ids": [920350],
            }
            fake_agent.queue_result({"entries": [{**event, "raw": "private"}]})
            assert (await panel.get(f"{SITE}/audit")).json() == {"entries": [event]}
            assert fake_agent.calls[-1]["op"] == "site.waf_audit"
            assert fake_agent.calls[-1]["params"] == {
                "user": "bob",
                "domain": "bob.example.test",
            }

    asyncio.run(scenario())
