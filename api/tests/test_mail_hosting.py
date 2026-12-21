import asyncio
from pathlib import Path

import pytest
import test_client_api
from alembic import command
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from typer.testing import CliRunner

from lpanel import cli
from lpanel import db as panel_db
from lpanel.agent import AgentClient
from lpanel.models import Account, AuditLog, Job, MailSettings, Plan, Site, User
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import jobs, mail

client_app = test_client_api.app

MAIL = "/api/client/mail"
ADMIN_MAIL = "/api/admin/mail"
ADMIN_ORIGIN = "https://admin.example.test"
PASSWORD = "a unique mailbox password"
EMPTY = {"mailboxes": [], "forwarders": [], "catch_all": None}


@pytest.fixture(autouse=True)
def mail_host(client_app: FastAPI) -> None:
    client_app.state.settings.mail_hosting = True
    with Session(client_app.state.db) as db, db.begin():
        account = db.get(Account, 2)
        assert account is not None
        account.provisioned_disk_mb = 512


def authorize(client_app: FastAPI, site_id: int = 2, revision: int = 0) -> None:
    admin = TestClient(client_app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    response = admin.post(
        f"{ADMIN_MAIL}/{site_id}/authorize",
        json={"revision": revision, "confirm_local_delivery": True},
    )
    assert response.status_code == 200, response.text


def test_client_submission_settings_follow_live_agent_readiness(
    client_app: FastAPI,
    fake_agent: FakeAgent,
) -> None:
    client_app.state.settings.mail_host = "mail.example.test"

    async def check() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as client,
        ):
            fake_agent.queue_result({"host": None})
            assert (await client.get(MAIL)).json()["submission"] is None
            fake_agent.queue_result({"host": "mail.example.test"})
            assert (await client.get(MAIL)).json()["submission"] == {
                "starttls_port": 587,
                "implicit_tls_port": 465,
            }
            fake_agent.queue_error("command_failed", "SMTP service unavailable")
            assert (await client.get(MAIL)).json()["submission"] is None
        assert [call["op"] for call in fake_agent.calls] == ["mail.submission"] * 3

    asyncio.run(check())


def configuration(revision: int = 0) -> dict[str, object]:
    return {
        "revision": revision,
        "mailboxes": [
            {
                "local": "support",
                "password": PASSWORD,
                "quota_mb": 100,
                "vacation": "Back next week.\r\nThank you.",
            }
        ],
        "forwarders": [{"local": "hello", "destination": "support@bob.example.test"}],
        "catch_all": "Filing+tag@example.org",
    }


def test_mail_routes_require_site_ownership_csrf_and_admin_host(
    client_app: FastAPI,
) -> None:
    client_app.state.settings.mail_host = "mail.example.test"
    alice = TestClient(client_app, base_url=ORIGIN, headers=headers("alice"))
    bob = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    overview = bob.get(MAIL).json()
    assert overview["host"] == client_app.state.settings.mail_host
    assert overview["submission"] is None
    assert alice.get(MAIL).json()["domains"] == []
    assert bob.get(MAIL).json()["domains"][0]["domain"] == "bob.example.test"
    assert bob.get(MAIL).json()["domains"][0]["authorized"] is False
    assert bob.put(f"{MAIL}/2", json=configuration()).status_code == 409
    with Session(client_app.state.db) as db:
        assert db.get(MailSettings, 2) is None
        assert db.scalar(select(Job.id).where(Job.kind == mail.APPLY)) is None
    assert alice.put(f"{MAIL}/2", json=configuration()).status_code == 404
    assert alice.get(f"{MAIL}/2/usage/support").status_code == 404
    no_csrf = headers("bob")
    del no_csrf[CSRF_HEADER]
    with TestClient(client_app, base_url=ORIGIN, headers=no_csrf) as invalid:
        assert invalid.put(f"{MAIL}/2", json=configuration()).status_code == 403
    assert alice.get("/api/admin/mail", headers=headers("admin")).status_code == 403
    admin_host = TestClient(client_app, base_url=ADMIN_ORIGIN)
    assert admin_host.get("/api/admin/mail", headers=headers("bob")).status_code == 401
    assert (
        admin_host.get("/api/admin/mail", headers=headers("admin")).status_code == 200
    )
    confirm = {"revision": 0, "confirm_local_delivery": True}
    path = f"{ADMIN_MAIL}/2/authorize"
    assert bob.post(path, json=confirm, headers=headers("admin")).status_code == 403
    assert (
        admin_host.post(path, json=confirm, headers=headers("bob")).status_code == 401
    )
    no_csrf = headers("admin")
    del no_csrf[CSRF_HEADER]
    assert admin_host.post(path, json=confirm, headers=no_csrf).status_code == 403
    assert (
        admin_host.post(
            path, json={"revision": 0}, headers=headers("admin")
        ).status_code
        == 422
    )
    authorize(client_app)
    assert bob.get(MAIL).json()["domains"][0]["authorized"] is True


def test_mail_update_rejects_duplicate_addresses_and_does_not_echo_passwords(
    client_app: FastAPI,
) -> None:
    authorize(client_app)
    bob = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    invalid = configuration()
    invalid["forwarders"] = [
        {"local": "support", "destination": "somewhere@example.org"}
    ]
    assert bob.put(f"{MAIL}/2", json=invalid).status_code == 422
    invalid["forwarders"] = [
        {"local": "other", "destination": "other@bob.example.test"}
    ]
    assert bob.put(f"{MAIL}/2", json=invalid).status_code == 422
    invalid["mailboxes"] = [
        {"local": "support", "password": "bad\x00password", "quota_mb": 1}
    ]
    rejected = bob.put(f"{MAIL}/2", json=invalid)
    assert rejected.status_code == 422
    assert "bad" not in rejected.text
    with Session(client_app.state.db) as db:
        assert db.get(MailSettings, 2) is None


def test_mail_jobs_publish_changes_and_keep_passwords_out_of_views(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    authorize(client_app)
    engine = client_app.state.db

    async def publish(revision: int) -> None:
        job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
        assert job is not None
        assert job.params == {"site_id": 2, "revision": revision}
        fake_agent.queue_result({"revision": revision})
        outcome = await mail.apply(
            engine,
            AgentClient(fake_agent.socket_path),
            client_app.state.license.require_active,
            job,
        )
        assert outcome.error is None
        jobs.finish_job(engine, job.id, outcome)

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
        ):
            saved = await panel.put(f"{MAIL}/2", json=configuration())
            assert saved.status_code == 202, saved.text
            assert saved.json()["state"] == "pending"
            assert PASSWORD not in saved.text and "password_hash" not in saved.text
            rejected = await panel.put(f"{MAIL}/2", json=configuration(1))
            assert rejected.status_code == 409
            deletion = await panel.delete("/api/client/sites/2")
            assert deletion.status_code == 409 and "mail" in deletion.text
            await publish(1)
            call = fake_agent.calls[-1]
            assert call["op"] == mail.APPLY
            assert call["params"]["user"] == "bob"
            assert call["params"]["domain"] == "bob.example.test"
            assert call["params"]["catch_all"] == "Filing+tag@example.org"
            with Session(engine) as db:
                record = db.get(MailSettings, 2)
                assert record is not None
                original = mail.MailConfig.model_validate(record.config).mailboxes[0]
                assert original.vacation == "Back next week.\nThank you."
                assert original.password_hash.startswith(
                    "$argon2id$v=19$m=65536,t=3,p=1$"
                )
                assert mail._hash.verify(original.password_hash, PASSWORD)
            assert PASSWORD not in repr(call)

            fake_agent.queue_result({"used_kib": 512})
            usage = await panel.get(f"{MAIL}/2/usage/support")
            assert usage.json() == {"used_kib": 512}
            change = configuration(1)
            change["mailboxes"] = [
                {
                    "local": "support",
                    "password": "replacement password",
                    "quota_mb": 256,
                }
            ]
            saved = await panel.put(f"{MAIL}/2", json=change)
            assert saved.status_code == 202, saved.text
            await publish(2)
            with Session(engine) as db:
                record = db.get(MailSettings, 2)
                assert record is not None
                changed = mail.MailConfig.model_validate(record.config).mailboxes[0]
                assert changed.id == original.id and changed.quota_mb == 256
                assert changed.password_hash != original.password_hash

            async with AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin:
                listed = await admin.get("/api/admin/mail")
                assert listed.json()["domains"][0]["mailboxes"][0]["quota_mb"] == 256
                assert "password" not in listed.text

            cleared = await panel.put(
                f"{MAIL}/2",
                json={
                    "revision": 2,
                    "mailboxes": [],
                    "forwarders": [],
                    "catch_all": None,
                },
            )
            assert cleared.status_code == 202
            async with AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url="https://admin.example.test",
                headers=headers("admin"),
            ) as admin:
                listed = await admin.get("/api/admin/mail")
                assert listed.json()["domains"][0]["mailboxes"][0]["local"] == "support"
                fake_agent.queue_result({"used_kib": 512})
                assert (await admin.get("/api/admin/mail/2/usage/support")).json() == {
                    "used_kib": 512
                }
            await publish(3)
            with Session(engine) as db:
                assert not mail.blocks_site_deletion(db, 2)
                assert PASSWORD not in str(db.scalars(select(AuditLog.details)).all())
                assert all(
                    "password" not in str(params)
                    for params in db.scalars(select(Job.params))
                )

    asyncio.run(scenario())


def test_restricted_license_cannot_retry_unpublished_mail_creation(
    client_app: FastAPI,
) -> None:
    authorize(client_app)
    engine = client_app.state.db
    with TestClient(client_app, base_url=ORIGIN, headers=headers("bob")) as panel:
        saved = panel.put(f"{MAIL}/2", json=configuration())
        assert saved.status_code == 202
        job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
        assert job is not None
        jobs.finish_job(engine, job.id, jobs.JobOutcome(error="First apply failed."))
        client_app.state.license.dev = False
        retry = configuration(1)
        retry["mailboxes"] = [{"local": "support", "quota_mb": 100}]
        assert panel.put(f"{MAIL}/2", json=retry).status_code == 402
        assert (
            panel.put(
                f"{MAIL}/2",
                json={
                    "revision": 1,
                    "mailboxes": [],
                    "forwarders": [],
                    "catch_all": None,
                },
            ).status_code
            == 202
        )


def test_admin_can_clear_mail_for_disabled_client_and_delete_site(
    client_app: FastAPI,
    fake_agent: FakeAgent,
) -> None:
    authorize(client_app)
    engine = client_app.state.db

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url=ADMIN_ORIGIN,
                headers=headers("admin"),
            ) as admin,
        ):
            agent = AgentClient(fake_agent.socket_path)
            license_check = client_app.state.license.require_active
            assert (
                await panel.put(
                    f"{MAIL}/2", json={**configuration(), "lists": ["updates"]}
                )
            ).status_code == 202
            job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
            assert job is not None
            fake_agent.queue_result({"revision": 1})
            jobs.finish_job(
                engine, job.id, await mail.apply(engine, agent, license_check, job)
            )
            path = f"{ADMIN_MAIL}/2/clear"
            confirm = {"revision": 1, "confirm_delete_messages": True}
            assert (await panel.post(path, json=confirm)).status_code == 403
            assert (
                await admin.post(path, json=confirm, headers=headers("bob"))
            ).status_code == 401
            with Session(engine) as db, db.begin():
                owner = db.get(User, 2)
                assert owner is not None
                owner.status = "disabled"
            assert (await admin.delete("/api/admin/sites/2")).status_code == 409

            assert (await admin.post(path, json={"revision": 1})).status_code == 422
            assert (
                await admin.post(
                    path, json={"revision": 1, "confirm_delete_messages": 1}
                )
            ).status_code == 422
            assert (
                await admin.post(path, json={**confirm, "revision": 0})
            ).status_code == 409
            assert (
                await admin.post(path, json=confirm, headers={CSRF_HEADER: ""})
            ).status_code == 403
            client_app.state.settings.mail_hosting = False
            client_app.state.license.dev = False
            response = await admin.post(path, json=confirm)
            assert response.status_code == 202, response.text
            assert response.json()["authorized"] is False
            assert response.json()["state"] == "pending"
            assert response.json()["can_clear"] is True
            assert (await admin.delete("/api/admin/sites/2")).status_code == 409
            with Session(engine) as db:
                assert (
                    db.scalar(
                        select(AuditLog).where(
                            AuditLog.action == "mail.cleared_by_admin"
                        )
                    )
                    is None
                )

            job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
            assert job is not None
            fake_agent.queue_result({"revision": 2})
            jobs.finish_job(
                engine, job.id, await mail.apply(engine, agent, license_check, job)
            )
            assert fake_agent.calls[-1]["op"] == mail.APPLY
            assert all(
                fake_agent.calls[-1]["params"][key] == value
                for key, value in EMPTY.items()
            )
            view = (await admin.get(ADMIN_MAIL)).json()["domains"][0]
            assert view["state"] == "applied" and view["can_clear"] is False
            assert view["lists"] == [] and view["published_lists"] == []
            assert view["split_delivery"] is None
            fake_agent.queue_result({"deleted": True})
            assert (await admin.delete("/api/admin/sites/2")).status_code == 204
            with Session(engine) as db:
                assert db.get(Site, 2) is None
                assert db.get(MailSettings, 2) is None
                entry = db.scalars(
                    select(AuditLog).where(AuditLog.action == "mail.cleared_by_admin")
                ).one()
                assert (entry.target, entry.user_id) == ("site:2", 3)
                assert entry.details["revision"] == 2

    asyncio.run(scenario())


def test_cli_queues_mail_clear_and_refuses_a_concurrent_update(
    client_app: FastAPI,
    fake_agent: FakeAgent,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authorize(client_app)
    engine = client_app.state.db
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path / "etc-lpanel")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setenv("LPANEL_DB_URL", client_app.state.settings.db_url)
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(fake_agent.socket_path))
    config = mail.MailConfig(
        forwarders=[mail.Forwarder(local="info", destination="info@example.org")]
    )
    with Session(engine) as db, db.begin():
        previous = Job(
            kind=mail.APPLY, status="ok", params={"site_id": 2, "revision": 7}
        )
        db.add(previous)
        db.flush()
        db.add(
            MailSettings(
                site_id=2,
                revision=7,
                applied_revision=7,
                job_id=previous.id,
                config=config.model_dump(mode="json"),
                applied_config=config.model_dump(mode="json"),
            )
        )
    runner = CliRunner()
    cleared = runner.invoke(cli.app, ["mail", "clear", "2"])
    assert cleared.exit_code == 0, cleared.output
    assert "queued at revision 8" in cleared.stdout
    pending = runner.invoke(cli.app, ["mail", "clear", "2"])
    assert pending.exit_code == 1
    assert "Wait for the current mail update" in pending.stderr

    async def publish() -> None:
        async with fake_agent.serve():
            job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
            assert job is not None
            fake_agent.queue_result({"revision": 8})
            outcome = await mail.apply(
                engine,
                AgentClient(fake_agent.socket_path),
                client_app.state.license.require_active,
                job,
            )
            jobs.finish_job(engine, job.id, outcome)

    asyncio.run(publish())
    with Session(engine) as db:
        assert not mail.blocks_site_deletion(db, 2)
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == "mail.cleared_by_admin")
        ).one()
        assert (entry.target, entry.user_id) == ("site:2", None)


def test_mailbox_quota_is_reserved_across_sites_and_pending_jobs(
    client_app: FastAPI,
) -> None:
    engine = client_app.state.db
    with Session(engine) as db, db.begin():
        db.add(
            Site(id=3, account_id=2, domain="second.example.test", php_version="8.3")
        )
    authorize(client_app)
    authorize(client_app, 3)
    panel = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))

    def edit(quota: int) -> dict[str, object]:
        return {
            **EMPTY,
            "revision": 0,
            "mailboxes": [
                {"local": "support", "password": PASSWORD, "quota_mb": quota}
            ],
        }

    assert panel.put(f"{MAIL}/2", json=edit(513)).status_code == 422
    assert panel.put(f"{MAIL}/2", json=edit(400)).status_code == 202
    assert panel.put(f"{MAIL}/3", json=edit(113)).status_code == 422
    assert panel.put(f"{MAIL}/3", json=edit(112)).status_code == 202


def test_undoing_failed_mailbox_removal_preserves_identity(
    client_app: FastAPI,
    fake_agent: FakeAgent,
) -> None:
    authorize(client_app)
    engine = client_app.state.db

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=client_app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
        ):
            agent = AgentClient(fake_agent.socket_path)
            license_check = client_app.state.license.require_active
            assert (
                await panel.put(f"{MAIL}/2", json=configuration())
            ).status_code == 202
            job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
            assert job is not None
            fake_agent.queue_result({"revision": 1})
            jobs.finish_job(
                engine, job.id, await mail.apply(engine, agent, license_check, job)
            )
            original = fake_agent.calls[-1]["params"]["mailboxes"]

            assert (
                await panel.put(f"{MAIL}/2", json={**EMPTY, "revision": 1})
            ).status_code == 202
            job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
            assert job is not None
            fake_agent.queue_error("config_test_failed", "test failure")
            failure = await mail.apply(engine, agent, license_check, job)
            assert failure.reconcile
            fake_agent.queue_error("not_found", "not committed")
            failed = await mail.recover(engine, agent, job)
            assert failed and failed.error
            jobs.finish_job(engine, job.id, failed)

            client_app.state.license.dev = False
            restore = {
                **EMPTY,
                "revision": 2,
                "mailboxes": [
                    {
                        "local": "support",
                        "quota_mb": 100,
                        "vacation": "Back next week.\nThank you.",
                    }
                ],
            }
            assert (await panel.put(f"{MAIL}/2", json=restore)).status_code == 202
            job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
            assert job is not None
            fake_agent.queue_result({"revision": 3})
            assert (await mail.apply(engine, agent, license_check, job)).error is None
            assert fake_agent.calls[-1]["params"]["mailboxes"] == original

    asyncio.run(scenario())


def test_restricted_license_fences_dispatch_and_only_recovers_committed_updates(
    client_app: FastAPI,
    fake_agent: FakeAgent,
) -> None:
    authorize(client_app)
    engine = client_app.state.db
    panel = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    assert panel.put(f"{MAIL}/2", json=configuration()).status_code == 202
    job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
    assert job is not None
    license_service = client_app.state.license
    license_service.dev = False

    async def scenario() -> None:
        async with fake_agent.serve():
            agent = AgentClient(fake_agent.socket_path)
            outcome = await mail.apply(
                engine, agent, license_service.require_active, job
            )
            assert outcome.error and "license" in outcome.error
            assert not fake_agent.calls
            fake_agent.queue_error("not_found", "not committed")
            absent = await mail.recover(engine, agent, job)
            assert absent and absent.error
            fake_agent.queue_result({"revision": 1})
            committed = await mail.recover(engine, agent, job)
            assert committed and committed.error is None
            jobs.finish_job(engine, job.id, committed)
            assert [call["op"] for call in fake_agent.calls] == [
                mail.RECONCILE,
                mail.RECONCILE,
            ]
            with Session(engine) as db:
                record = db.get(MailSettings, 2)
                assert record and record.applied_revision == 1

    asyncio.run(scenario())


def test_identical_mail_saves_keep_the_applied_revision(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    authorize(client_app)
    panel = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    engine = client_app.state.db
    body = configuration()
    assert panel.put(f"{MAIL}/2", json=body).status_code == 202
    job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
    assert job is not None

    async def publish() -> None:
        async with fake_agent.serve():
            fake_agent.queue_result({"revision": 1})
            agent = AgentClient(fake_agent.socket_path)
            result = await mail.apply(
                engine, agent, client_app.state.license.require_active, job
            )
            assert result.error is None
            jobs.finish_job(engine, job.id, result)

    asyncio.run(publish())
    body["revision"] = 1
    duplicate = panel.put(f"{MAIL}/2", json=body)
    assert duplicate.status_code == 202, duplicate.text
    assert duplicate.json()["revision"] == 1
    assert duplicate.json()["state"] == "applied"
    assert jobs.claim_next_job(engine, include_kind=mail.APPLY) is None


def test_reserved_mail_domain_and_out_of_range_ids(client_app: FastAPI) -> None:
    client_app.state.settings.smtp_from = "panel@bob.example.test"
    admin = TestClient(client_app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    panel = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    action = {"revision": 0, "confirm_local_delivery": True}
    assert admin.post(f"{ADMIN_MAIL}/2/authorize", json=action).status_code == 409
    assert panel.put(f"{MAIL}/2", json=configuration()).status_code == 409
    wide = 2**63
    assert admin.post(f"{ADMIN_MAIL}/{wide}/authorize", json=action).status_code == 422
    assert panel.put(f"{MAIL}/{wide}", json=configuration()).status_code == 422
    assert panel.get(f"{MAIL}/{wide}/usage/support").status_code == 422


def test_mail_ingress_accepts_largest_vacation_settings(client_app: FastAPI) -> None:
    authorize(client_app)
    panel = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    body = {
        **EMPTY,
        "revision": 0,
        "mailboxes": [
            {
                "local": f"mailbox-{i}",
                "password": PASSWORD,
                "quota_mb": 1,
                "vacation": "x" * 4096,
            }
            for i in range(20)
        ],
    }
    response = panel.put(f"{MAIL}/2", json=body)
    assert response.status_code == 202, response.text


def test_plan_quota_and_confirmed_account_cleanup(client_app: FastAPI) -> None:
    engine = client_app.state.db
    with Session(engine) as db, db.begin():
        account = db.get(Account, 2)
        assert account is not None
        plan = db.get(Plan, account.plan_id)
        assert plan is not None
        plan.mail_quota_mb = 60
        db.add(
            Site(id=3, account_id=2, domain="second.example.test", php_version="8.3")
        )

    authorize(client_app)
    authorize(client_app, 3)
    panel = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    assert panel.put(f"{MAIL}/2", json=configuration()).status_code == 422
    admin = TestClient(client_app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    path = f"{ADMIN_MAIL}/accounts/2/clear"
    assert admin.post(path, json={"confirm_delete_messages": 1}).status_code == 422
    response = admin.post(path, json={"confirm_delete_messages": True})
    assert response.status_code == 202, response.text
    assert len(response.json()) == 2
    assert all(not site["authorized"] for site in response.json())
    with Session(engine) as db:
        assert db.scalar(
            select(AuditLog).where(AuditLog.action == "mail.clear_account")
        )


def test_spam_policy_is_admin_only_and_recovers_committed_agent_revision(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    from lpanel.services import mail_spam

    path = f"{ADMIN_MAIL}/spam-policy"
    admin = TestClient(client_app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    data = {
        "revision": 0,
        "policy": {
            "enabled": True,
            "require_helo": True,
            "check_sender": True,
            "check_recipient": True,
            "rbls": ["ZEN.Spamhaus.org"],
            "account_rate": 120,
        },
    }
    wrong_host = TestClient(client_app, base_url=ORIGIN, headers=headers("admin"))
    assert wrong_host.put(path, json=data).status_code == 403
    assert admin.put(path, json=data, headers=headers("bob")).status_code == 401
    no_csrf = headers("admin")
    del no_csrf[CSRF_HEADER]
    assert (
        TestClient(client_app, base_url=ADMIN_ORIGIN, headers=no_csrf)
        .put(path, json=data)
        .status_code
        == 403
    )
    assert (
        admin.put(
            path, json={"revision": 0, "policy": {"rbls": ["list.test, permit"]}}
        ).status_code
        == 422
    )
    queued = admin.put(path, json=data)
    assert queued.status_code == 202, queued.text
    assert queued.json()["state"] == "pending"
    assert queued.json()["policy"]["rbls"] == ["zen.spamhaus.org"]
    assert admin.put(path, json=data).status_code == 409

    engine = client_app.state.db

    async def publish() -> None:
        async with fake_agent.serve():
            job = jobs.claim_next_job(engine, include_kind=mail_spam.CONFIGURE)
            assert job is not None
            agent = AgentClient(fake_agent.socket_path)
            fake_agent.queue_result({"revision": 1})
            result = await mail_spam.configure_spam(agent, job)
            assert result.error is None
            assert fake_agent.calls[-1]["op"] == "mail.configure_spam"
            fake_agent.queue_result({"revision": 1})
            recovered = await mail_spam.recover(agent, job)
            assert recovered is not None and recovered.error is None
            jobs.finish_job(engine, job.id, recovered)

    asyncio.run(publish())
    assert admin.get(ADMIN_MAIL).json()["spam_policy"]["applied_enabled"] is True
    assert admin.get(ADMIN_MAIL).json()["spam_policy"]["state"] == "applied"
    with Session(engine) as db:
        assert any(
            row.details.get("action") == mail_spam.CONFIGURE
            for row in db.scalars(select(AuditLog))
        )

    reset = {"revision": 1, "policy": {}}
    queued_reset = admin.put(path, json=reset)
    assert queued_reset.status_code == 202
    assert queued_reset.json()["applied_enabled"] is True
    assert admin.put(path, json=reset).status_code == 409

    async def recover_reset() -> None:
        async with fake_agent.serve():
            job = jobs.claim_next_job(engine, include_kind=mail_spam.CONFIGURE)
            assert job is not None
            agent = AgentClient(fake_agent.socket_path)
            # A successful transport reply for the request revision does not
            # confirm that the privileged policy has actually been cleared.
            fake_agent.queue_result({"revision": 2})
            result = await mail_spam.configure_spam(agent, job)
            assert result.error is not None and result.reconcile
            reset_id = mail_spam.PolicyJob.model_validate(job.params).reset_id
            assert reset_id is not None
            for reply in (
                {"revision": 0},
                {"revision": 2, "reset": True, "reset_id": "0" * 32},
            ):
                fake_agent.queue_result(reply)
                interrupted = await mail_spam.recover(agent, job)
                assert interrupted is not None and interrupted.error is not None
            fake_agent.queue_result(
                {"revision": 2, "reset": True, "reset_id": reset_id}
            )
            recovered = await mail_spam.recover(agent, job)
            assert recovered is not None and recovered.error is None
            jobs.finish_job(engine, job.id, recovered)

    asyncio.run(recover_reset())
    policy = admin.get(ADMIN_MAIL).json()["spam_policy"]
    assert policy["revision"] == 2
    assert policy["state"] == "applied"
    assert policy["applied_enabled"] is False
    assert admin.put(path, json={"revision": 2, "policy": {}}).json() == policy
    assert admin.put(path, json=data).status_code == 409


def test_mailbox_spam_settings_are_scoped_and_validate_senders(
    client_app: FastAPI,
) -> None:
    authorize(client_app)
    bob = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    alice = TestClient(client_app, base_url=ORIGIN, headers=headers("alice"))
    invalid = configuration()
    invalid["mailboxes"] = [
        {
            "local": "support",
            "password": PASSWORD,
            "quota_mb": 100,
            "spam": {
                "threshold": 7,
                "move_to_junk": True,
                "allow": ["trusted@example.net"],
                "block": ["TRUSTED@example.net"],
            },
        }
    ]
    assert bob.put(f"{MAIL}/2", json=invalid).status_code == 422
    data = configuration()
    data["mailboxes"] = [
        {
            "local": "support",
            "password": PASSWORD,
            "quota_mb": 100,
            "spam": {
                "threshold": 7,
                "move_to_junk": True,
                "allow": ["Trusted@example.net"],
                "block": ["unknown@example.net"],
            },
        }
    ]
    refused = bob.put(f"{MAIL}/2", json=data)
    assert refused.status_code == 422
    assert "Sender allow lists are unavailable for incoming mail." in refused.text
    data["mailboxes"][0]["spam"]["allow"] = []
    assert alice.put(f"{MAIL}/2", json=data).status_code == 404
    assert alice.get(MAIL).json()["domains"] == []
    saved = bob.put(f"{MAIL}/2", json=data)
    assert saved.status_code == 202, saved.text
    mailbox = saved.json()["mailboxes"][0]
    assert mailbox["spam"]["allow"] == []
    assert mailbox["spam"]["block"] == ["unknown@example.net"]


def test_filter_updates_preserve_omitted_filters_and_accept_explicit_removal(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    authorize(client_app)
    engine = client_app.state.db
    rule = {
        "header": "subject",
        "comparison": "contains",
        "value": 'Invoice "paid"',
        "action": {"kind": "move", "folder": "Receipts"},
    }
    mailbox = {"local": "support", "quota_mb": 100}
    transport = ASGITransport(app=client_app)

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("bob")
            ) as bob,
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("alice")
            ) as alice,
        ):
            first = {
                **EMPTY,
                "revision": 0,
                "mailboxes": [{**mailbox, "password": PASSWORD, "filters": [rule]}],
            }
            assert (await alice.put(f"{MAIL}/2", json=first)).status_code == 404
            invalid = {
                **first,
                "mailboxes": [{**mailbox, "filters": [{**rule, "value": "é" * 65}]}],
            }
            assert (await bob.put(f"{MAIL}/2", json=invalid)).status_code == 422
            invalid["mailboxes"][0]["filters"] = [rule] * 9
            assert (await bob.put(f"{MAIL}/2", json=invalid)).status_code == 422
            edits = [
                first,
                {**EMPTY, "revision": 1, "mailboxes": [{**mailbox, "quota_mb": 101}]},
                {**EMPTY, "revision": 2, "mailboxes": [{**mailbox, "filters": []}]},
            ]
            for revision, data in enumerate(edits, 1):
                saved = await bob.put(f"{MAIL}/2", json=data)
                assert saved.status_code == 202, saved.text
                assert saved.json()["mailboxes"][0].get("filters", []) == (
                    [rule] if revision < 3 else []
                )
                job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
                assert job is not None
                fake_agent.queue_result({"revision": revision})
                outcome = await mail.apply(
                    engine,
                    AgentClient(fake_agent.socket_path),
                    client_app.state.license.require_active,
                    job,
                )
                assert outcome.error is None
                jobs.finish_job(engine, job.id, outcome)
                sent = fake_agent.calls[-1]["params"]["mailboxes"][0]
                assert sent.get("filters", []) == ([rule] if revision < 3 else [])

    asyncio.run(scenario())


def test_delivery_history_uses_the_owned_published_domain(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    engine = client_app.state.db
    authorize(client_app)
    with Session(engine) as db, db.begin():
        generation = mail.tracking_generation(db, 2)

        published = {"mailboxes": [{"local": "support", "quota_mb": 100}]}
        db.add(
            MailSettings(
                site_id=2,
                revision=1,
                applied_revision=1,
                job_id=1,
                applied_config=published,
                config=published,
            )
        )
    transport = ASGITransport(app=client_app)
    endpoint = f"{MAIL}/2/tracking"
    event = {
        "timestamp": 1_700_000_000,
        "recipient": "support@bob.example.test",
        "status": "sent",
        "dsn": "2.0.0",
        "queue_id": "ABCD1234",
    }

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("bob")
            ) as bob,
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("alice")
            ) as alice,
        ):
            assert (await alice.get(endpoint)).status_code == 404
            assert not fake_agent.calls
            fake_agent.queue_result(
                {
                    "events": [
                        {**event, "ownership_generation": generation},
                        {
                            **event,
                            "ownership_generation": generation,
                            "recipient": "private@alice.example.test",
                        },
                        {
                            **event,
                            "ownership_generation": generation,
                            "recipient": "bob.example.test",
                        },
                        {
                            **event,
                            "timestamp": 1_900_000_000,
                            "ownership_generation": generation + 1,
                        },
                        event,
                    ],
                    "truncated": False,
                }
            )
            response = await bob.get(endpoint)
            assert response.status_code == 200, response.text
            assert response.json() == {"events": [event], "truncated": False}
            assert fake_agent.calls[-1]["op"] == "mail.tracking"
            assert fake_agent.calls[-1]["params"] == {
                "user": "bob",
                "domain": "bob.example.test",
                "ownership_generation": generation,
            }

    asyncio.run(scenario())


def test_reused_site_id_excludes_previous_owner_queue_entries_and_retry(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    engine = client_app.state.db
    domain = "tracking.example.test"

    def create_site(account_id: int) -> int:
        with Session(engine) as db, db.begin():
            site = Site(account_id=account_id, domain=domain, php_version="8.3")
            db.add(site)
            db.flush()
            return site.id

    async def publish(panel: AsyncClient, site_id: int) -> int:
        saved = await panel.put(
            f"{MAIL}/{site_id}",
            json={**configuration(), "forwarders": [], "catch_all": None},
        )
        assert saved.status_code == 202, saved.text
        job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
        assert job is not None
        fake_agent.queue_result({"revision": 1})
        outcome = await mail.apply(
            engine,
            AgentClient(fake_agent.socket_path),
            client_app.state.license.require_active,
            job,
        )
        assert outcome.error is None
        jobs.finish_job(engine, job.id, outcome)
        return int(fake_agent.calls[-1]["params"]["ownership_generation"])

    async def scenario() -> None:
        transport = ASGITransport(app=client_app)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("alice")
            ) as alice,
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("bob")
            ) as bob,
        ):
            site_id = create_site(1)
            authorize(client_app, site_id)
            first_generation = await publish(alice, site_id)
            endpoint = f"{MAIL}/{site_id}/tracking"
            queued = {
                "timestamp": 1_700_000_000,
                "recipient": f"support@{domain}",
                "status": "deferred",
                "dsn": "4.4.1",
                "queue_id": "ABCD1234",
            }
            old_entry = {**queued, "ownership_generation": first_generation}
            fake_agent.queue_result({"events": [old_entry], "truncated": False})
            assert (await alice.get(endpoint)).json() == {
                "events": [queued],
                "truncated": False,
            }

            # Insert through SQLite's default rowid allocator to exercise reuse.
            with Session(engine) as db, db.begin():
                db.delete(db.get_one(Site, site_id))
            assert create_site(2) == site_id
            authorize(client_app, site_id)
            second_generation = await publish(bob, site_id)
            assert second_generation > first_generation

            retry = {
                **old_entry,
                "timestamp": 1_700_000_010,
                "status": "sent",
                "dsn": "2.0.0",
            }
            fake_agent.queue_result({"events": [retry, old_entry], "truncated": False})
            response = await bob.get(endpoint)
            assert response.status_code == 200, response.text
            assert (
                fake_agent.calls[-1]["params"]["ownership_generation"]
                == second_generation
            )
            assert response.json() == {"events": [], "truncated": False}
            assert (await alice.get(endpoint)).status_code == 404

    asyncio.run(scenario())


def test_tracking_migration_backfills_and_rotates_generations(
    client_app: FastAPI,
) -> None:
    engine = client_app.state.db
    with Session(engine) as db, db.begin():
        db.add(Site(account_id=1, domain="tracking.example.test", php_version="8.3"))
    with panel_db.migration_transaction(engine) as connection:
        config = panel_db.migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0055")
    panel_db.migrate(client_app.state.settings.db_url)

    with Session(engine) as db, db.begin():
        site = db.scalars(select(Site).where(Site.account_id == 1)).one()
        alice_generation = mail.tracking_generation(db, site.id)
        bob_generation = mail.tracking_generation(db, 2)
        assert alice_generation != bob_generation
        site.account_id = 2
        db.flush()
        reassigned = mail.tracking_generation(db, site.id)
        assert reassigned > max(alice_generation, bob_generation)
        assert mail.tracking_generation(db, 2) == bob_generation
        db.get_one(Account, 2).owner_user_id = 1
        db.flush()
        assert mail.tracking_generation(db, site.id) > reassigned
        assert mail.tracking_generation(db, 2) > reassigned


def test_mail_queue_requires_admin_host_role_and_csrf_and_audits_changes(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    queue_id = "ABCD1234"
    token = "a" * 64
    endpoint = f"{ADMIN_MAIL}/queue"
    message = {
        "id": queue_id,
        "token": token,
        "arrival_time": 1_700_000_000,
        "queue": "deferred",
        "sender": "person@example.org",
        "recipients": [],
        "recipient_count": 0,
        "size_bytes": 100,
    }
    edit = {"token": token, "operation": "delete"}
    transport = ASGITransport(app=client_app)

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=transport, base_url=ADMIN_ORIGIN, headers=headers("admin")
            ) as admin,
            AsyncClient(
                transport=transport, base_url=ORIGIN, headers=headers("admin")
            ) as wrong_host,
            AsyncClient(
                transport=transport, base_url=ADMIN_ORIGIN, headers=headers("bob")
            ) as client,
        ):
            path = f"{endpoint}/{queue_id}"
            assert (await wrong_host.get(endpoint)).status_code == 403
            assert (await client.get(endpoint)).status_code == 401
            assert (
                await client.get(f"{path}/headers", params={"token": token})
            ).status_code == 401
            assert (await wrong_host.post(path, json=edit)).status_code == 403
            assert (
                await admin.post(path, json=edit, headers={CSRF_HEADER: ""})
            ).status_code == 403
            assert (await admin.post(f"{endpoint}/ALL", json=edit)).status_code == 422
            assert not fake_agent.calls
            fake_agent.queue_result(
                {"messages": [message], "truncated": False, "next_cursor": None}
            )
            assert (await admin.get(endpoint)).json()["messages"] == [message]
            fake_agent.queue_result(
                {"headers": "Subject: example\n", "truncated": False}
            )
            assert (await admin.get(f"{path}/headers", params={"token": token})).json()[
                "headers"
            ] == "Subject: example\n"
            for operation in ("retry", "hold", "release", "delete"):
                fake_agent.queue_result({})
                assert (
                    await admin.post(path, json={**edit, "operation": operation})
                ).status_code == 204
                assert fake_agent.calls[-1]["params"] == {
                    "action": "change",
                    "id": queue_id,
                    "token": token,
                    "operation": operation,
                }

    asyncio.run(scenario())
    with Session(client_app.state.db) as db:
        assert set(
            db.scalars(
                select(AuditLog.action).where(AuditLog.target == f"queue:{queue_id}")
            )
        ) == {
            "mail.queue.retry",
            "mail.queue.hold",
            "mail.queue.release",
            "mail.queue.delete",
        }
