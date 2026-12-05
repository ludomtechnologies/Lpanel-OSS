import asyncio

import test_client_api
from argon2 import PasswordHasher
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers

from lpanel.agent import AgentClient
from lpanel.models import Account, AuditLog
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import ftp, jobs

client_app = test_client_api.app
ADMIN = "/api/admin/tools/ftp"
ACCOUNT = "/api/client/accounts/2/ftp"
PASSWORD = "a-unique-ftps-password-1"
BODY = {
    "site_id": 2,
    "password": PASSWORD,
    "quota_mb": 250,
    "quota_files": 1000,
    "sessions": 2,
}
LOGIN = {
    "name": "publish",
    "username": "bob.publish",
    "site": "bob.example.test",
    "directory": ".lpanel-ftp/bob.example.test",
    "quota_mb": 250,
    "quota_files": 1000,
    "sessions": 2,
}


def test_ftp_routes_reject_foreign_accounts_sites_admin_hosts_and_missing_csrf(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    alice = TestClient(client_app, base_url=ORIGIN, headers=headers("alice"))
    assert alice.get(ACCOUNT).status_code == 404
    assert alice.post(ACCOUNT, json={**BODY, "name": "publish"}).status_code == 404
    assert alice.put(f"{ACCOUNT}/publish", json=BODY).status_code == 404
    assert alice.delete(f"{ACCOUNT}/publish").status_code == 404
    assert (
        alice.post(
            "/api/client/accounts/1/ftp", json={**BODY, "name": "publish"}
        ).status_code
        == 404
    )
    assert alice.get(ADMIN, headers=headers("admin")).status_code == 403
    assert (
        alice.put(ADMIN, headers=headers("admin"), json={"enabled": True}).status_code
        == 403
    )

    no_csrf = headers("bob")
    del no_csrf[CSRF_HEADER]
    bob = TestClient(client_app, base_url=ORIGIN, headers=no_csrf)
    assert bob.post(ACCOUNT, json={**BODY, "name": "publish"}).status_code == 403
    oversized = bob.post(
        ACCOUNT,
        headers=headers("bob"),
        json={**BODY, "name": "publish", "quota_mb": 513},
    )
    assert oversized.status_code == 422
    assert PASSWORD not in oversized.text
    assert not fake_agent.calls


def test_ftp_accounts_keep_credentials_out_of_replies_and_audit(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    client_app.state.settings.mail_host = "mail.example.test"

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as bob,
        ):
            fake_agent.queue_result({"enabled": True, "accounts": [], "limit": 10})
            loaded = await bob.get(ACCOUNT)
            assert loaded.status_code == 200, loaded.text
            assert loaded.json()["sites"] == [{"id": 2, "domain": "bob.example.test"}]
            assert loaded.json()["host"] == "mail.example.test"
            assert loaded.json()["port"] == 21

            fake_agent.queue_result(LOGIN)
            created = await bob.post(ACCOUNT, json={**BODY, "name": "publish"})
            assert created.status_code == 201, created.text
            assert created.json() == LOGIN
            assert created.headers["cache-control"] == "no-store"

            fake_agent.queue_result(LOGIN)
            updated = await bob.put(f"{ACCOUNT}/publish", json=BODY)
            assert updated.status_code == 200, updated.text

            fake_agent.queue_result(None)
            assert (await bob.delete(f"{ACCOUNT}/publish")).status_code == 204

    asyncio.run(scenario())
    assert fake_agent.calls[0]["params"] == {"action": "list", "user": "bob"}
    for index, is_create in [(1, True), (2, False)]:
        params = fake_agent.calls[index]["params"]
        assert params["create"] is is_create
        assert params["site"] == "bob.example.test"
        assert params["user"] == "bob"
        assert "password" not in params and "path" not in params
        digest = params["hash"]
        assert isinstance(digest, str)
        assert digest.startswith("$argon2id$v=19$m=7168,t=5,p=1$")
        assert PasswordHasher().verify(digest, PASSWORD)
    assert (
        fake_agent.calls[1]["params"]["hash"] != fake_agent.calls[2]["params"]["hash"]
    )
    with Session(client_app.state.db) as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.action.like("ftp.%"))).all()
        assert len(audit) == 6
        assert all(
            row.user_id == 2 and row.details == {"login": "publish"} for row in audit
        )


def test_new_ftp_username_length_includes_account_prefix(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    with Session(client_app.state.db) as db:
        account = db.get(Account, 2)
        assert account is not None
        account.username = "a" * 24
        db.commit()

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as bob,
        ):
            rejected = await bob.post(ACCOUNT, json={**BODY, "name": "publishx"})
            assert rejected.status_code == 422
            assert "at most 32 characters" in rejected.json()["detail"]
            assert not fake_agent.calls
            fake_agent.queue_result({**LOGIN, "username": "a" * 24 + ".publish"})
            accepted = await bob.post(ACCOUNT, json={**BODY, "name": "publish"})
            assert accepted.status_code == 201, accepted.text
            assert len(accepted.json()["username"]) == 32

    asyncio.run(scenario())


def test_admin_queues_and_runs_the_optional_component_change(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin,
        ):
            before = {"enabled": False, "running": False, "installed": False}
            fake_agent.queue_result(before)
            status = await admin.get(ADMIN)
            assert status.status_code == 200, status.text
            assert status.json()["enabled"] is False
            queued = await admin.put(ADMIN, json={"enabled": True})
            assert queued.status_code == 202, queued.text
            job = jobs.claim_next_job(client_app.state.db, include_kind=ftp.CONFIGURE)
            assert job is not None
            assert str(job.id) == queued.json()["job_id"]
            after = {"enabled": True, "running": True, "installed": True}
            fake_agent.queue_result(after)
            outcome = await ftp.run_job(
                AgentClient(fake_agent.socket_path),
                job,
            )
            assert outcome.error is None
            assert outcome.result == after
            assert fake_agent.calls[-1]["params"] == {
                "action": "configure",
                "enabled": True,
            }

    asyncio.run(scenario())
