import asyncio
import socket

import pytest
import test_client_api
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import (
    ASGITransport,
    AsyncClient,
    ByteStream,
    MockTransport,
    Request,
    Response,
)
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers

from lpanel.agent import AgentClient
from lpanel.models import AuditLog, Job, Setting, Site
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import jobs, webmail

client_app = test_client_api.app
ADMIN = "https://admin.example.test"
SETTINGS = "/api/admin/tools/webmail"
HOST = "webmail.mail.example.test"


def test_webmail_mutations_require_admin_host_role_and_csrf(
    client_app: FastAPI,
) -> None:
    data = {"enabled": True}
    client = TestClient(client_app, base_url=ORIGIN, headers=headers("admin"))
    assert client.put(SETTINGS, json=data).status_code == 403
    admin = TestClient(client_app, base_url=ADMIN)
    assert admin.put(SETTINGS, headers=headers("alice"), json=data).status_code == 401
    no_csrf = headers("admin")
    del no_csrf[CSRF_HEADER]
    assert admin.put(SETTINGS, headers=no_csrf, json=data).status_code == 403


@pytest.mark.anyio
async def test_webmail_reconciles_publication_and_reads_current_branding(
    client_app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = client_app.state.settings
    config.mail_hosting = True
    config.mail_host = "mail.example.test"
    engine = client_app.state.db
    with Session(engine) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    disabled = {
        "enabled": False,
        "installed": True,
        "host": None,
        "configured_host": HOST,
        "issue": None,
        "generation": None,
    }

    async def import_logo(url: str | None) -> str:
        assert url == "https://assets.example.test/logo.png"
        return "R0lGODlh"

    monkeypatch.setattr(webmail, "_import_logo", import_logo)
    async with (
        fake_agent.serve(),
        AsyncClient(transport=ASGITransport(app=client_app), base_url=ADMIN) as client,
    ):
        assert (
            await client.get(f"{ORIGIN}/api/client/mail", headers=headers("alice"))
        ).json()["webmail_url"] is None
        fake_agent.queue_result(disabled)
        setup = await client.get(SETTINGS, headers=headers("admin"))
        assert setup.json()["host"] == HOST
        assert setup.json()["url"] is None
        change = await client.put(
            SETTINGS, headers=headers("admin"), json={"enabled": True}
        )
        assert change.status_code == 202
        job_id = int(change.json()["job_id"])
        duplicate = await client.put(
            SETTINGS, headers=headers("admin"), json={"enabled": True}
        )
        assert duplicate.json() == {"job_id": str(job_id)}
        edit = await client.put(
            "/api/admin/settings",
            headers=headers("admin"),
            json={
                "brand_name": "Example Hosting",
                "brand_color": "#123456",
                "logo_url": "https://assets.example.test/logo.png",
                "revision": 0,
            },
        )
        assert edit.status_code == 200
        job = jobs.claim_next_job(engine, include_kind=webmail.CONFIGURE)
        assert job is not None and job.id == job_id
        status = {
            **disabled,
            "enabled": True,
            "host": HOST,
            "generation": webmail._generation(job),
        }
        with Session(engine) as db:
            assert db.scalar(
                select(AuditLog).where(
                    AuditLog.target == f"job:{job_id}", AuditLog.action == "job.enqueue"
                )
            )
        agent = AgentClient(fake_agent.socket_path)
        fake_agent.queue_error("config_test_failed", "Roundcube sign-in probe failed")
        fake_agent.queue_result(disabled)
        failure = await webmail.run_job(agent, engine, config, job)
        assert failure.error == "Roundcube sign-in probe failed"
        assert (
            await client.get(f"{ORIGIN}/api/client/mail", headers=headers("alice"))
        ).json()["webmail_url"] is None
        fake_agent.queue_result({})
        fake_agent.queue_result(status)
        outcome = await webmail.run_job(agent, engine, config, job)
        assert outcome.error is None
        jobs.finish_job(engine, job.id, outcome)
        assert fake_agent.calls[-2]["params"] == {
            "generation": webmail._generation(job),
            "change": {
                "action": "enable",
                "branding": {
                    "name": "Example Hosting",
                    "color": "#123456",
                    "logo": "R0lGODlh",
                },
            },
        }
        mail = await client.get(f"{ORIGIN}/api/client/mail", headers=headers("alice"))
        assert mail.json()["webmail_url"] == f"https://{HOST}/"
        assert [domain["account"] for domain in mail.json()["domains"]] == ["alice"]
        fake_agent.queue_result(status)
        admin = await client.get(SETTINGS, headers=headers("admin"))
        assert admin.json()["url"] == f"https://{HOST}/"

        edit = await client.put(
            "/api/admin/settings",
            headers=headers("admin"),
            json={"brand_color": "#654321", "revision": edit.json()["revision"]},
        )
        assert edit.status_code == 200
        refresh = jobs.claim_next_job(engine, include_kind=webmail.CONFIGURE)
        assert refresh is not None
        fake_agent.queue_result({})
        fake_agent.queue_result(status)
        outcome = await webmail.run_job(agent, engine, config, refresh)
        assert outcome.error is None
        jobs.finish_job(engine, refresh.id, outcome)
        assert fake_agent.calls[-2]["params"] == {
            "generation": webmail._generation(refresh),
            "change": {
                "action": "refresh",
                "branding": {
                    "name": "Example Hosting",
                    "color": "#654321",
                    "logo": "R0lGODlh",
                },
            },
        }

        disable_request = await client.put(
            SETTINGS, headers=headers("admin"), json={"enabled": False}
        )
        assert disable_request.status_code == 202
        disable = jobs.claim_next_job(engine, include_kind=webmail.CONFIGURE)
        assert (
            disable is not None and str(disable.id) == disable_request.json()["job_id"]
        )
        fake_agent.queue_result({})
        fake_agent.queue_result(
            {**disabled, "generation": webmail._generation(disable)}
        )
        outcome = await webmail.run_job(agent, engine, config, disable)
        assert outcome.error is None
        jobs.finish_job(engine, disable.id, outcome)
        assert (
            await client.get(f"{ORIGIN}/api/client/mail", headers=headers("alice"))
        ).json()["webmail_url"] is None


@pytest.mark.anyio
async def test_webmail_recovers_lost_commit_and_keeps_previous_generation_on_failure(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    config = client_app.state.settings
    config.mail_hosting = True
    config.mail_host = "mail.example.test"
    engine = client_app.state.db
    with Session(engine) as db:
        enable_id = int(webmail.enqueue(db, True, 1, "127.0.0.1").job_id)
    enable = jobs.claim_next_job(engine, include_kind=webmail.CONFIGURE)
    assert enable is not None and enable.id == enable_id

    committed = {
        "enabled": True,
        "installed": True,
        "host": HOST,
        "configured_host": HOST,
        "generation": webmail._generation(enable),
        "issue": "The IMAPS probe currently fails.",
    }
    async with fake_agent.serve():
        agent = AgentClient(fake_agent.socket_path, timeout=0.1)
        fake_agent.queue_response(None)
        lost = await webmail.run_job(agent, engine, config, enable)
        assert lost.reconcile
        fake_agent.queue_result(committed)
        recovered = await webmail.recover_job(agent, engine, config, enable)
        assert recovered is not None and recovered.error is None
        jobs.finish_job(engine, enable.id, recovered)
        assert [call["op"] for call in fake_agent.calls] == [
            webmail.CONFIGURE,
            "webmail.status",
        ]
        with Session(engine) as db:
            assert webmail.client_url(db, config) == f"https://{HOST}/"
            # Model a stale database cache while the first generation still serves.
            setting = db.get(Setting, webmail.PUBLISHED_HOST)
            assert setting is not None
            db.delete(setting)
            db.commit()
            retry = webmail.enqueue(db, True, 1, "127.0.0.1")
        job = jobs.claim_next_job(engine, include_kind=webmail.CONFIGURE)
        assert job is not None and str(job.id) == retry.job_id
        fake_agent.queue_result(committed)
        fake_agent.queue_error("config_test_failed", "IMAPS unavailable")
        fake_agent.queue_result(committed)
        failed = await webmail.recover_job(agent, engine, config, job)
        assert failed is not None and failed.error == "IMAPS unavailable"
        jobs.finish_job(engine, job.id, failed)
        with Session(engine) as db:
            assert webmail.client_url(db, config) == f"https://{HOST}/"
            assert db.get(Job, job.id).status == "failed"
        with Session(engine) as db:
            webmail.enqueue(db, False, 1, "127.0.0.1")
        disable = jobs.claim_next_job(engine, include_kind=webmail.CONFIGURE)
        assert disable is not None
        fake_agent.queue_result(
            {
                **committed,
                "enabled": False,
                "host": None,
                "generation": webmail._generation(disable),
            }
        )
        disabled = await webmail.recover_job(agent, engine, config, disable)
        assert disabled is not None and disabled.error is None
        jobs.finish_job(engine, disable.id, disabled)
        with Session(engine) as db:
            assert db.get(Setting, webmail.PUBLISHED_HOST) is None


@pytest.mark.anyio
async def test_brand_logo_is_copied_from_pinned_public_https_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[Request] = []
    addresses = ["127.0.0.1", "93.184.215.14"]

    async def resolve(host: str, port: int, *, type: int) -> list[tuple[object, ...]]:
        assert (host, port, type) == ("brand.example.test", 443, socket.SOCK_STREAM)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))
            for address in addresses
        ]

    def logo_response(request: Request) -> Response:
        calls.append(request)
        if request.url.path == "/redirect.png":
            return Response(302, headers={"Location": "https://127.0.0.1/private"})
        return Response(200, stream=ByteStream(b"GIF89a"))

    def logo_client(*, trust_env: bool) -> AsyncClient:
        assert not trust_env
        return AsyncClient(transport=MockTransport(logo_response), trust_env=trust_env)

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", resolve)
    monkeypatch.setattr(webmail, "AsyncClient", logo_client)
    assert (
        await webmail._import_logo("https://brand.example.test/logo.gif") == "R0lGODlh"
    )
    assert calls[0].url.host == "93.184.215.14"
    assert calls[0].headers["Host"] == "brand.example.test"
    assert calls[0].extensions["sni_hostname"] == "brand.example.test"
    assert await webmail._import_logo("https://brand.example.test/redirect.png") is None
    addresses.pop()
    assert await webmail._import_logo("https://brand.example.test/logo.gif") is None
    assert len(calls) == 2
