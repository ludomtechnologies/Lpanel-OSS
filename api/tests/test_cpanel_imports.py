import asyncio
import os
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Event

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as app  # noqa: PLC0414 - pytest fixture re-export

from lpanel.db import db_path, write_transaction
from lpanel.models import (
    Account,
    AuditLog,
    Database,
    DnsZone,
    Job,
    MailSettings,
    OutboxEmail,
    Site,
    User,
)
from lpanel.routers.admin import cpanel_imports as imports_router
from lpanel.services import cpanel_imports as imports
from lpanel.services import cpanel_intake as intake
from lpanel.services import cpanel_services, jobs, mail, phpmyadmin

ADMIN = "https://admin.example.test"
PREFIX = "/api/admin/cpanel-imports"
DIGEST = "a" * 64
RESTORE_READY = {"datadir": "/var/lib/mysql", "reason": None}
RESTORE_BLOCKED = {
    **RESTORE_READY,
    "reason": "an enforced XFS project quota is unavailable",
}
RESTORE_BLOCKER = "Bounded database restore is unavailable because an enforced XFS project quota is unavailable."


def test_intake_requires_admin_host_csrf_and_confines_local_archive(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    spool = tmp_path / "incoming"
    inbox = tmp_path / "local"
    inbox.mkdir(mode=0o750)
    monkeypatch.setattr(intake, "DIRECTORY", spool)
    monkeypatch.setattr(intake, "INBOX", inbox)
    monkeypatch.setattr(intake, "_INBOX_OWNER", os.getuid())
    monkeypatch.setattr(intake, "MAX_ARCHIVE", 128 * 1024)
    upload = f"{PREFIX}/archives"
    write = {
        "X-Archive-Name": "cpmove-legacy.tar.gz",
        "Content-Type": "application/octet-stream",
    }
    assert (
        TestClient(app, base_url=ORIGIN, headers=headers())
        .post(upload, content=b"x", headers=write)
        .status_code
        == 403
    )
    assert (
        TestClient(app, base_url=ORIGIN, headers=headers("admin"))
        .post(upload, content=b"x", headers=write)
        .status_code
        == 403
    )
    missing_csrf = headers("admin")
    del missing_csrf["X-CSRF-Token"]
    assert (
        TestClient(app, base_url=ADMIN, headers=missing_csrf)
        .post(upload, content=b"x", headers=write)
        .status_code
        == 403
    )
    assert not spool.exists()
    browser = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    payload = b"x" * (64 * 1024 + 1)
    uploaded = browser.post(upload, content=payload, headers=write)
    assert uploaded.status_code == 201, uploaded.text
    assert (spool / f"{uploaded.json()['archive']}.tar.gz").read_bytes() == payload
    assert (
        browser.post(upload, content=b"x" * (128 * 1024 + 1), headers=write).status_code
        == 413
    )
    assert (
        browser.post(
            upload, content=iter([payload, payload]), headers=write
        ).status_code
        == 413
    )
    assert not list(spool.glob("*.part"))
    assert len(list(spool.glob("*.tar.gz"))) == 1
    assert (
        browser.post(
            f"{upload}/local", json={"filename": "../cpmove-legacy.tar.gz"}
        ).status_code
        == 422
    )
    outside = tmp_path / "archive.tar.gz"
    outside.write_bytes(b"test contents")
    (inbox / "cpmove-link.tar.gz").symlink_to(outside)
    assert (
        browser.post(
            f"{upload}/local", json={"filename": "cpmove-link.tar.gz"}
        ).status_code
        == 409
    )
    local = inbox / "backup-legacy.tar.gz"
    local.write_bytes(b"local archive")
    local.chmod(0o644)
    assert (
        browser.post(f"{upload}/local", json={"filename": local.name}).status_code
        == 409
    )
    local.chmod(0o640)
    response = browser.post(f"{upload}/local", json={"filename": local.name})
    assert response.status_code == 201, response.text
    saved = spool / f"{response.json()['archive']}.tar.gz"
    assert saved.read_bytes() == b"local archive"
    assert saved.stat().st_mode & 0o777 == 0o600
    with Session(app.state.db) as db:
        event = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "cpanel.archive_received",
                AuditLog.target == f"cpanel:{response.json()['archive']}",
            )
        )
        assert event is not None and event.user_id == 3


def test_failed_upload_audits_expiry_and_keeps_leased_archives(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(intake, "DIRECTORY", tmp_path)
    monkeypatch.setattr(intake, "MAX_ARCHIVE", 20)
    expired, leased = "a" * 32, "b" * 32
    for archive in (expired, leased):
        path = tmp_path / f"{archive}.tar.gz"
        path.write_bytes(b"backup")
        old = time.time() - intake.RETENTION - 10
        os.utime(path, (old, old))
    browser = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    original_audit = imports_router.audit

    def unavailable(*args, **kwargs) -> None:
        raise OSError("audit unavailable")

    def upload():
        return browser.post(
            f"{PREFIX}/archives",
            content=b"x" * 21,
            headers={
                "X-Archive-Name": "cpmove-legacy.tar.gz",
                "Content-Type": "application/octet-stream",
            },
        )

    with intake.lease(leased):
        monkeypatch.setattr(imports_router, "audit", unavailable)
        assert upload().status_code == 507
        assert (tmp_path / f"{expired}.tar.gz").exists()
        monkeypatch.setattr(imports_router, "audit", original_audit)
        assert upload().status_code == 413
    assert not (tmp_path / f"{expired}.tar.gz").exists()
    assert (tmp_path / f"{leased}.tar.gz").exists()
    with Session(app.state.db) as db:
        events = db.scalars(
            select(AuditLog).where(AuditLog.action.like("cpanel.archive%"))
        ).all()
        assert [
            (event.action, event.target, event.user_id, event.details)
            for event in events
        ] == [("cpanel.archive_expiry_requested", f"cpanel:{expired}", 3, {"size": 6})]


def seed_preview(app: FastAPI, archive: str, report: imports.ImportPreview) -> int:
    with Session(app.state.db, expire_on_commit=False) as db, db.begin():
        preview = Job(
            kind=imports.PREVIEW,
            status="ok",
            params={
                "request": {
                    "archive": archive,
                    "target": {"kind": "existing", "account_id": 1},
                }
            },
            result={"report": report.model_dump(mode="json"), "digest": DIGEST},
        )
        db.add(preview)
        db.flush()
        return preview.id


def review_report(*sites: imports.SourceSite) -> imports.ImportPreview:
    return imports.ImportPreview(
        username="alice",
        plan_id=1,
        owner_user_id=1,
        php_version="8.3",
        sites=list(sites),
        databases=[],
        file_bytes=1,
        file_entries=1,
        skipped_links=0,
        conflicts=[],
        unsupported=[],
    )


@pytest.mark.parametrize("expiry_first", [False, True])
def test_archive_expiry_and_import_start_take_lease_before_sqlite(
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    expiry_first: bool,
) -> None:
    monkeypatch.setattr(intake, "DIRECTORY", tmp_path)
    archive = "a" * 32
    path = tmp_path / f"{archive}.tar.gz"
    path.write_bytes(b"a")
    old = time.time() - intake.RETENTION - 10
    os.utime(path, (old, old))
    preview = seed_preview(app, archive, review_report())
    expiring, lease_attempted, writing, expired_checked = (
        Event(),
        Event(),
        Event(),
        Event(),
    )
    lease = intake.lease

    @contextmanager
    def observed_lease(key):
        lease_attempted.set()
        with lease(key):
            yield

    @contextmanager
    def observed_write(db):
        with write_transaction(db):
            writing.set()
            if not expiry_first:
                assert expired_checked.wait(5)
            yield

    def begin():
        with Session(app.state.db, expire_on_commit=False) as db:
            try:
                return imports.start(db, preview, 3, "192.0.2.10").status
            except intake.IntakeError:
                return "expired"

    def mark_expiry(key, size):
        expiring.set()
        assert lease_attempted.wait(5)
        with Session(app.state.db) as db, write_transaction(db, busy_timeout_ms=500):
            imports.audit(
                db, "test.expiry", f"cpanel:{key}", user_id=3, ip="192.0.2.10"
            )

    def expire():
        try:
            return intake._intake_usage(mark_expiry)
        finally:
            expired_checked.set()

    monkeypatch.setattr(intake, "lease", observed_lease)
    monkeypatch.setattr(imports, "write_transaction", observed_write)
    with ThreadPoolExecutor(max_workers=2) as pool:
        if expiry_first:
            expiry = pool.submit(expire)
            assert expiring.wait(5)
            start = pool.submit(begin)
            assert expiry.result(5) == 0
            assert start.result(5) == "expired"
        else:
            start = pool.submit(begin)
            assert writing.wait(5)
            expiry = pool.submit(expire)
            assert expiry.result(5) == 1
            assert start.result(5) == "queued"


def test_dry_run_and_resume_after_a_lost_database_restore_reply(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(intake, "DIRECTORY", tmp_path / "incoming")
    monkeypatch.setattr(phpmyadmin, "installed", lambda: True)
    browser = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    engine = app.state.db
    settings = app.state.settings
    agent = app.state.agent
    upload = browser.post(
        f"{PREFIX}/archives",
        content=b"synthetic fixture",
        headers={
            "X-Archive-Name": "cpmove-legacy.tar.gz",
            "Content-Type": "application/octet-stream",
        },
    )
    assert upload.status_code == 201, upload.text
    archive = upload.json()["archive"]
    preview_request = {
        "archive": archive,
        "target": {
            "kind": "new",
            "username": "migrated",
            "plan_id": 1,
            "owner_user_id": 1,
        },
    }
    response = browser.post(f"{PREFIX}/previews", json=preview_request)
    assert response.status_code == 202, response.text
    preview_id = response.json()["id"]
    assert browser.post(f"{PREFIX}/{preview_id}/run").status_code == 409

    inspection = imports.Inspection(
        digest=DIGEST,
        inventory=imports.Inventory(
            source_user="legacy",
            file_bytes=500,
            file_entries=6,
            skipped_links=1,
            sites=[
                imports.SourceSite(
                    domain="imported.example.net",
                    docroot="public_html",
                    php="8.2",
                    aliases=[],
                )
            ],
            databases=[
                imports.SourceDatabase(
                    source="legacy_shop",
                    local_grant=imports.SourceGrant(
                        user="legacy_writer", privileges=["SELECT"]
                    ),
                    unsupported=None,
                ),
                imports.SourceDatabase(
                    source="legacy_related",
                    local_grant=None,
                    unsupported="the dump contains foreign keys",
                ),
            ],
            unsupported=["Mail settings"],
            services=cpanel_services.Inventory(
                dns=[
                    cpanel_services.Zone.model_validate(
                        {
                            "domain": "imported.example.net",
                            "manual_review": False,
                            "records": [
                                {
                                    "name": "@",
                                    "type": "A",
                                    "ttl": 300,
                                    "value": "192.0.2.10",
                                }
                            ],
                        }
                    )
                ],
            ),
        ),
    ).model_dump(mode="json")

    async def run() -> None:
        async with fake_agent.serve():
            fake_agent.queue_result(inspection)
            fake_agent.queue_result({"php_versions": ["8.3"], "php_default": "8.3"})
            fake_agent.queue_result(RESTORE_BLOCKED)
            job = jobs.claim_next_job(engine, include_kind=imports.PREVIEW)
            assert job is not None and job.id == preview_id
            outcome = await asyncio.to_thread(
                imports.preview_job, engine, agent, settings, job
            )
            jobs.finish_job(engine, job.id, outcome)
            rows = (await asyncio.to_thread(browser.get, PREFIX)).json()
            assert rows[0]["report"]["conflicts"] == [RESTORE_BLOCKER]
            blocked = await asyncio.to_thread(
                browser.post, f"{PREFIX}/{preview_id}/run"
            )
            assert blocked.status_code == 409
            next_preview = await asyncio.to_thread(
                browser.post, f"{PREFIX}/previews", json=preview_request
            )
            assert next_preview.status_code == 202
            ready_id = next_preview.json()["id"]
            fake_agent.calls.clear()

            fake_agent.queue_result(inspection)
            fake_agent.queue_result({"php_versions": ["8.3"], "php_default": "8.3"})
            fake_agent.queue_result(RESTORE_READY)
            job = jobs.claim_next_job(engine, include_kind=imports.PREVIEW)
            assert job is not None and job.id == ready_id
            outcome = await asyncio.to_thread(
                imports.preview_job, engine, agent, settings, job
            )
            jobs.finish_job(engine, job.id, outcome)

            rows = (await asyncio.to_thread(browser.get, PREFIX)).json()
            report = rows[0]["report"]
            assert report["conflicts"] == []
            assert report["php_version"] == "8.3"
            assert report["dns_enabled"] is False
            assert report["services"]["dns"][0]["records"][0]["value"] == "192.0.2.10"
            assert report["databases"][0]["db_user"] == "migrated_writer"
            assert report["databases"][0]["privileges"] == ["SELECT"]
            assert len(report["databases"]) == 1
            assert (
                "legacy_related — the dump contains foreign keys"
                in report["unsupported"]
            )
            assert [call["op"] for call in fake_agent.calls] == [
                "backup.cpanel_inspect",
                "system.info",
                "backup.database_restore_status",
            ]
            resumed = await asyncio.to_thread(browser.post, f"{PREFIX}/{ready_id}/run")
            assert resumed.status_code == 202, resumed.text
            job_id = resumed.json()["id"]

            async def step() -> jobs.JobOutcome:
                claimed = jobs.claim_next_job(engine, include_kind=imports.IMPORT)
                assert claimed is not None and claimed.id == job_id
                outcome = await asyncio.to_thread(
                    imports.import_job,
                    engine,
                    agent,
                    settings,
                    db_path(settings.db_url),
                    app.state.license,
                    claimed,
                )
                jobs.finish_job(engine, claimed.id, outcome)
                return outcome

            for result in (
                inspection,
                {"php_versions": ["8.3"], "php_default": "8.3"},
                RESTORE_BLOCKED,
            ):
                fake_agent.queue_result(result)
            outcome = await step()
            assert outcome.error == RESTORE_BLOCKER
            with Session(engine) as db:
                assert db.get_one(Job, job_id).params.get("started") is not True
                assert (
                    db.scalar(select(Account).where(Account.username == "migrated"))
                    is None
                )
            assert {call["op"] for call in fake_agent.calls}.isdisjoint(
                {"account.create", "db.create", "backup.cpanel_database"}
            )

            response = await asyncio.to_thread(browser.post, f"{PREFIX}/{ready_id}/run")
            assert response.status_code == 202 and response.json()["id"] == job_id
            for result in (
                inspection,
                {"php_versions": ["8.3"], "php_default": "8.3"},
                RESTORE_READY,
                {"user": "migrated"},
                {"uid": 1210},
                {"name": "migrated_shop", "db_user": "migrated_writer"},
            ):
                fake_agent.queue_result(result)
            fake_agent.queue_response(b"")
            outcome = await step()
            assert outcome.error == "Agent closed the connection without a response."
            with Session(engine) as db:
                assert "restored" not in db.get_one(Job, job_id).params
                database = db.scalar(
                    select(Database).where(Database.name == "migrated_shop")
                )
                assert database is not None
                database_id = database.id

            client = TestClient(app, base_url=ORIGIN, headers=headers("alice"))
            path = f"/api/client/databases/{database_id}"
            reset = await asyncio.to_thread(client.post, f"{path}/reset-password")
            assert reset.status_code == 409 and "reserved" in reset.json()["detail"]
            deleted = await asyncio.to_thread(client.delete, path)
            assert deleted.status_code == 409 and "reserved" in deleted.json()["detail"]
            launch = await asyncio.to_thread(client.post, f"{path}/phpmyadmin")
            assert launch.status_code == 409 and "reserved" in launch.json()["detail"]
            reconcile = await asyncio.to_thread(
                browser.post, f"/api/admin/databases/{database_id}/reconcile"
            )
            assert (
                reconcile.status_code == 409
                and "reserved" in reconcile.json()["detail"]
            )
            listed = await asyncio.to_thread(client.get, "/api/client/databases")
            assert listed.status_code == 200
            assert database_id not in {database["id"] for database in listed.json()}
            assert {call["op"] for call in fake_agent.calls}.isdisjoint(
                {"db.set_password", "db.delete", "db.reconcile"}
            )

            response = await asyncio.to_thread(browser.post, f"{PREFIX}/{ready_id}/run")
            assert response.status_code == 202 and response.json()["id"] == job_id
            fake_agent.queue_result(RESTORE_BLOCKED)
            outcome = await step()
            assert outcome.error and "enforced XFS project quota" in outcome.error
            assert fake_agent.calls[-1]["op"] == "backup.database_restore_status"

            response = await asyncio.to_thread(browser.post, f"{PREFIX}/{ready_id}/run")
            assert response.status_code == 202 and response.json()["id"] == job_id
            fake_agent.queue_result(RESTORE_READY)
            fake_agent.queue_result({"uid": 1211})
            outcome = await step()
            assert outcome.error == "The target account's Unix identity changed."

            response = await asyncio.to_thread(browser.post, f"{PREFIX}/{ready_id}/run")
            assert response.status_code == 202 and response.json()["id"] == job_id
            for result in (RESTORE_READY, {"uid": 1210}, {}):
                fake_agent.queue_result(result)
            fake_agent.queue_error(
                "command_failed", "The destination files currently conflict."
            )
            outcome = await step()
            assert outcome.error == "The destination files currently conflict."
            with Session(engine) as db:
                assert db.get_one(Job, job_id).params["restored"] == ["migrated_shop"]

            listed = await asyncio.to_thread(client.get, "/api/client/databases")
            assert next(row for row in listed.json() if row["id"] == database_id)[
                "password_reset_required"
            ]
            fake_agent.queue_result(
                {"name": "migrated_shop", "db_user": "migrated_writer"}
            )
            reset = await asyncio.to_thread(client.post, f"{path}/reset-password")
            assert reset.status_code == 200, reset.text
            assert fake_agent.calls[-1]["op"] == "db.set_password"

            # Simulate a run started with an older service preview. Resuming
            # must recheck the same archive before it trusts queued services.
            with Session(engine) as db, db.begin():
                old = db.get_one(Job, job_id)
                old.params = {
                    key: value
                    for key, value in old.params.items()
                    if key != "services_reviewed"
                }
            rechecked = imports.Inspection.model_validate(inspection)
            rechecked.inventory.unsupported.append(
                "imported.example.net: DNSSEC key material requires manual review before DNS cutover"
            )
            rechecked.inventory.services.dns[0].manual_review = True
            response = await asyncio.to_thread(browser.post, f"{PREFIX}/{ready_id}/run")
            assert response.status_code == 202 and response.json()["id"] == job_id
            for result in (
                rechecked.model_dump(mode="json"),
                {"uid": 1210},
                {},
                {"docroot": "/home/migrated/web/imported.example.net/public_html"},
            ):
                fake_agent.queue_result(result)
            outcome = await step()
            assert outcome.error is None, outcome.error
            assert outcome.result and "Import complete" in str(outcome.result)
            rows = (await asyncio.to_thread(browser.get, PREFIX)).json()
            assert any(
                "hosted DNS is disabled" in line
                for line in rows[0]["final_report"]["skipped"]
            )
            assert any(
                "DNSSEC key material" in line
                for line in rows[0]["final_report"]["skipped"]
            )
            for token in ("alice", "bob"):
                job_viewer = TestClient(app, base_url=ORIGIN, headers=headers(token))
                denied = await asyncio.to_thread(
                    job_viewer.get, f"/api/client/jobs/{job_id}"
                )
                assert denied.status_code == 404

            operations = [call["op"] for call in fake_agent.calls]
            assert (
                operations.count("account.create") == operations.count("db.create") == 1
            )
            assert operations.count("backup.cpanel_database") == 2
            assert operations.count("db.set_password") == 1
            create = next(
                call for call in fake_agent.calls if call["op"] == "db.create"
            )
            assert create["params"]["privileges"] == ["SELECT"]
            restores = [
                call["params"]
                for call in fake_agent.calls
                if call["op"] == "backup.cpanel_database"
            ]
            assert restores[0] == restores[1]
            assert restores[0]["digest"] == DIGEST
            with Session(engine) as db:
                account = db.scalar(
                    select(Account).where(Account.username == "migrated")
                )
                assert account
                assert db.scalar(select(Site).where(Site.account_id == account.id))
                database = db.scalar(
                    select(Database).where(Database.account_id == account.id)
                )
                assert database is not None and not database.password_reset_required
                stored = db.get_one(Job, job_id)
                assert stored.account_id is None
                assert restores[0]["password"] not in str(stored.params)
                assert restores[0]["password"] not in str(stored.result)

    asyncio.run(run())


def test_import_holds_apache_sites_and_dns_until_review_and_queues_acme(
    app: FastAPI,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(intake, "DIRECTORY", tmp_path)
    engine = app.state.db
    settings = app.state.settings
    settings.dns_enabled = True
    settings.dns_nameservers = "ns.example.org"
    monkeypatch.setattr(cpanel_services.dns_settings, "live", lambda config: config)
    archive = "b" * 32
    (tmp_path / f"{archive}.tar.gz").write_bytes(b"fixture")
    held = "held.example.net"
    alias = "alias.example.net"
    mapped = "mapped.example.net"
    report = review_report(
        imports.SourceSite(
            domain=held,
            aliases=[alias],
            docroot="public_html",
            php="8.3",
            access=imports.ApacheAccess(manual_review=True),
        ),
        imports.SourceSite(
            domain=mapped,
            aliases=[],
            docroot="mapped",
            php="8.3",
            access=imports.ApacheAccess(denied=["/private"]),
        ),
    )
    records = [{"name": "@", "type": "MX", "ttl": 300, "value": "10 mail.example.net."}]
    report.services.dns = [
        cpanel_services.Zone.model_validate(
            {"domain": alias, "manual_review": True, "records": records}
        )
    ]
    report.services.needs_certificate = [mapped]
    report.dns_enabled = True
    preview = seed_preview(app, archive, report)

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ADMIN,
                headers=headers("admin"),
            ) as admin,
        ):
            response = await admin.post(f"{PREFIX}/{preview}/run")
            assert response.status_code == 202, response.text
            job_id = response.json()["id"]
            with Session(engine) as db, db.begin():
                row = db.get_one(Job, job_id)
                row.params = {
                    **row.params,
                    "started": True,
                    "services_reviewed": True,
                    "import_safety": 1,
                }

            async def step():
                job = jobs.claim_next_job(engine, include_kind=imports.IMPORT)
                assert job is not None and job.id == job_id
                outcome = await asyncio.to_thread(
                    imports.import_job,
                    engine,
                    app.state.agent,
                    settings,
                    db_path(settings.db_url),
                    app.state.license,
                    job,
                )
                jobs.finish_job(engine, job.id, outcome)
                return outcome

            fake_agent.queue_result({"uid": 1200})
            fake_agent.queue_result(
                {
                    mapped: {
                        "manual_review": False,
                        "rules": {
                            "revision": 1,
                            "redirects": [],
                            "errors": [],
                            "denied": ["/private"],
                            "protection": [],
                        },
                    }
                }
            )
            fake_agent.queue_response(b"")
            outcome = await step()
            assert outcome.error == "Agent closed the connection without a response."
            assert fake_agent.calls[-1]["params"]["import_id"] == job_id
            assert all(call["op"] != "site.create" for call in fake_agent.calls)
            with Session(engine) as db:
                site = db.scalar(select(Site).where(Site.domain == held))
                assert site is not None and site.pending_action == "create"
                assert site.dns_import_hold == [alias, held]
                assert site.site_tools and site.site_tools["import_hold"] is True
                site_id = site.id

            assert (await admin.post(f"{PREFIX}/{preview}/run")).status_code == 202
            for result in (
                {"uid": 1200},
                {},
                {"docroot": "/held"},
                {"docroot": "/mapped"},
            ):
                fake_agent.queue_result(result)
            outcome = await step()
            assert outcome.error is None, outcome.error
            publications = [
                call["params"]
                for call in fake_agent.calls
                if call["op"] == "backup.cpanel_files"
            ]
            assert len(publications) == 2 and publications[0] == publications[1]
            creates = {
                call["params"]["domain"]: call["params"]
                for call in fake_agent.calls
                if call["op"] == "site.create"
            }
            assert creates[held]["initial_tools"]["import_hold"] is True
            assert creates[mapped]["initial_tools"]["denied"] == ["/private"]
            assert not creates[mapped]["initial_tools"].get("import_hold", False)

            dns = cpanel_services.dns
            dns.reconcile_inventory(engine, settings)
            with Session(engine) as db:
                assert db.get(DnsZone, held) is None and db.get(DnsZone, alias) is None
                certificate_job = db.scalar(
                    select(Job).where(Job.kind == "ssl.issue", Job.status == "queued")
                )
                assert certificate_job is not None
                assert certificate_job.params["domain"] == mapped
                site = db.get_one(Site, site_id)
                assert site.site_tools and site.site_tools["import_hold"] is True
                saved_tools = site.site_tools
            status = (await admin.get(PREFIX)).json()[0]
            assert status["apache_holds"] == [held]
            assert status["dns_holds"] == {alias: site_id, held: site_id}

            fake_agent.queue_result({})
            reviewed = await admin.put(
                f"/api/admin/dns/zones/{alias}/import-review",
                json={"site_id": site_id, "records": records},
            )
            assert reviewed.status_code == 200, reviewed.text
            dns.reconcile_inventory(engine, settings)
            with Session(engine) as db:
                assert db.get(DnsZone, held) is None
                assert db.get_one(DnsZone, alias).records == records
            denied = await admin.post(
                f"{PREFIX}/{preview}/run", json={"acknowledge_apache": [mapped]}
            )
            assert denied.status_code == 409
            activate = await admin.post(
                f"{PREFIX}/{preview}/run", json={"acknowledge_apache": [held]}
            )
            assert activate.status_code == 202, activate.text
            for result in (
                {"uid": 1200},
                saved_tools,
                {**saved_tools, "import_hold": False, "revision": 2},
            ):
                fake_agent.queue_result(result)
            outcome = await step()
            assert outcome.error is None, outcome.error
            assert fake_agent.calls[-1]["op"] == "site.set_tools"
            assert (await admin.get(PREFIX)).json()[0]["apache_holds"] == []
            with Session(engine) as db:
                assert db.scalar(
                    select(AuditLog.id).where(
                        AuditLog.action == "cpanel.apache_acknowledged"
                    )
                )

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("rule", "known", "start", "stop", "active"),
    [
        (True, True, 100, 201, True),
        (True, True, 200, None, True),
        (True, True, 201, None, False),
        (True, True, None, 200, False),
        (False, True, None, None, False),
        (True, False, None, None, False),
    ],
)
def test_autoresponder_activation_requires_the_source_rule_and_open_window(
    rule,
    known,
    start,
    stop,
    active,
) -> None:
    assert (
        cpanel_services.Autoresponder(
            source_rule=rule, schedule_known=known, start=start, stop=stop
        ).active(200)
        is active
    )


def test_cpanel_service_import_reuses_owned_service_paths(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = app.state.db
    settings = app.state.settings
    settings.mail_hosting = True
    settings.dns_enabled = True
    settings.dns_nameservers = "ns.example.org"
    monkeypatch.setattr(cpanel_services.dns_settings, "live", lambda config: config)
    domain = "imported.example.net"
    with Session(engine) as db, db.begin():
        db.get_one(User, 1).email_verified_at = datetime.now(UTC).replace(tzinfo=None)
        db.add(Site(id=1, account_id=1, domain=domain, php_version="8.3"))
    cpanel_services.dns.reconcile_inventory(engine, settings)
    saved_hash = mail._hash.hash("fixture mailbox password")
    source_mail = cpanel_services.MailDomain.model_validate(
        {
            "domain": domain,
            "mailboxes": [
                {
                    "local": "support",
                    "quota_mb": 20,
                    "messages": 2,
                    "bytes": 120,
                    "vacation": "Away",
                    "autoresponder": {
                        "source_rule": True,
                        "schedule_known": True,
                        "start": 100,
                        "stop": None,
                    },
                    "reset_password": False,
                },
                {
                    "local": "billing",
                    "vacation": "Archived reply",
                    "autoresponder": {
                        "source_rule": True,
                        "schedule_known": True,
                        "start": 100,
                        "stop": 200,
                    },
                    "quota_mb": 20,
                    "messages": 0,
                    "bytes": 0,
                    "reset_password": True,
                },
            ],
            "forwarders": [{"local": "hello", "destination": f"support@{domain}"}],
            "catch_all": None,
        }
    )
    zone = cpanel_services.Zone.model_validate(
        {
            "domain": domain,
            "records": [{"name": "@", "type": "A", "ttl": 300, "value": "192.0.2.10"}],
            "manual_review": False,
        }
    )
    cron = cpanel_services.Cron(
        line=10,
        schedule="* * * * *",
        php=True,
        path=f"web/{domain}/public_html/task.php",
        args=[],
    )
    empty_cron = {
        "revision": 0,
        "jobs": [],
        "stats": {},
        "legacy_jobs": 0,
        "php_versions": ["8.3"],
    }

    async def scenario() -> None:
        async with fake_agent.serve():
            with Session(engine, expire_on_commit=False) as db:
                importer = cpanel_services.Import(
                    db=db,
                    engine=engine,
                    agent=app.state.agent,
                    settings=settings,
                    database_path=db_path(settings.db_url),
                    job_id=100,
                    account_id=1,
                    owner_id=1,
                    actor_id=3,
                    ip="192.0.2.3",
                    username="alice",
                    account_uid=1210,
                    archive="a" * 32,
                    digest=DIGEST,
                    site_ids={domain: 1},
                    require_license=app.state.license.require_active,
                )
                for held in [
                    zone.model_copy(update={"manual_review": True}),
                    cpanel_services.Zone(domain=domain, records=zone.records),
                ]:
                    manual = await asyncio.to_thread(importer.zone, held, settings)
                    assert not manual.applied
                    assert "manual publication" in manual.skipped[0]
                    assert not fake_agent.calls
                fake_agent.queue_result({"expires_at": "2027-12-01T00:00:00Z"})
                cert = await asyncio.to_thread(importer.certificate, domain)
                assert "installed" in cert.applied[0]
                assert fake_agent.calls[-1]["params"]["account_uid"] == 1210

                fake_agent.queue_result({"support": saved_hash})
                task = asyncio.create_task(
                    asyncio.to_thread(importer.mail, source_mail)
                )
                deadline = time.monotonic() + 10
                child = jobs.claim_next_job(engine, include_kind=mail.APPLY)
                while child is None and time.monotonic() < deadline:
                    await asyncio.sleep(0.05)
                    child = jobs.claim_next_job(engine, include_kind=mail.APPLY)
                assert child is not None
                jobs.finish_job(
                    engine, child.id, jobs.JobOutcome(error="Maildir copy failed.")
                )
                with pytest.raises(
                    cpanel_services.ServiceConflict, match="Maildir copy failed"
                ):
                    await task
                async with AsyncClient(
                    transport=ASGITransport(app=app), base_url=ORIGIN, headers=headers()
                ) as panel:
                    response = await panel.get("/api/client/mail")
                    draft = next(
                        item
                        for item in response.json()["domains"]
                        if item["site_id"] == 1
                    )
                    assert draft["state"] == "failed"
                    assert draft["mailboxes"] == draft["forwarders"] == []
                    save = await panel.put(
                        "/api/client/mail/1",
                        json={
                            "revision": 1,
                            "mailboxes": [{"local": "support", "quota_mb": 20}],
                            "forwarders": [],
                            "catch_all": None,
                        },
                    )
                    assert save.status_code == 409, save.text
                    assert "Resume the mail import" in save.text
                async with AsyncClient(
                    transport=ASGITransport(app=app),
                    base_url=ADMIN,
                    headers=headers("admin"),
                ) as admin:
                    relay = await admin.put(
                        "/api/admin/mail/1/split-delivery",
                        json={"revision": 1, "host": "relay.example.org"},
                    )
                    assert relay.status_code == 409, relay.text
                    assert "Resume the mail import" in relay.text
                with Session(engine) as verify:
                    current = verify.get_one(MailSettings, 1)
                    assert current.job_id == child.id and current.revision == 1
                    assert current.applied_config == {}
                    assert verify.get_one(Job, child.id).status == "failed"

                retry = asyncio.create_task(
                    asyncio.to_thread(importer.mail, source_mail)
                )
                deadline = time.monotonic() + 10
                claimed = jobs.claim_next_job(engine, include_kind=mail.APPLY)
                while claimed is None and time.monotonic() < deadline:
                    await asyncio.sleep(0.05)
                    claimed = jobs.claim_next_job(engine, include_kind=mail.APPLY)
                assert claimed is not None and claimed.id == child.id
                fake_agent.queue_result({"revision": 1})
                outcome = await mail.apply(
                    engine, app.state.agent, importer.require_license, claimed
                )
                assert outcome.error is None
                jobs.finish_job(engine, claimed.id, outcome)
                result = await retry
                assert "2 messages" in result.applied[0]
                assert result.skipped == [
                    f"billing@{domain}: autoresponder imported disabled. Review its source schedule.",
                    f"billing@{domain}: set a new mailbox password in the client panel.",
                ]
                assert fake_agent.calls[-1]["op"] == "backup.cpanel_mail_apply"
                assert saved_hash not in repr(child.params)
                assert await asyncio.to_thread(importer.mail, source_mail) == result
                alien = source_mail.model_copy(update={"domain": "bob.example.test"})
                assert (await asyncio.to_thread(importer.mail, alien)).skipped

                for reply in (empty_cron, empty_cron, {**empty_cron, "revision": 1}):
                    fake_agent.queue_result(reply)
                legacy_cron = cron.model_copy(
                    update={"line": 9, "args": ["--token=fixture-secret"]}
                )
                timed = await asyncio.to_thread(
                    importer.cron, [legacy_cron, cron], "8.3"
                )
                assert timed.applied
                assert timed.skipped == [
                    "Cron line 9: command arguments require manual migration."
                ]
                call = next(
                    call
                    for call in fake_agent.calls
                    if call["op"] == "account.set_cron_jobs"
                )
                assert call["params"]["jobs"][0]["kind"]["script"] == cron.path
                assert len(call["params"]["jobs"]) == 1
                assert call["params"]["jobs"][0]["args"] == []

                fake_agent.queue_result({})
                names = await asyncio.to_thread(importer.zone, zone, settings)
                assert "queued for publication" in names.applied[0]
                foreign = zone.model_copy(update={"domain": "bob.example.test"})
                assert (
                    await asyncio.to_thread(importer.zone, foreign, settings)
                ).skipped

            with Session(engine) as db:
                assert db.get_one(Site, 1).ssl_enabled
                assert not db.get_one(Site, 2).ssl_enabled
                assert db.get(MailSettings, 2) is None
                record = db.get_one(MailSettings, 1)
                assert (
                    record.applied_config["mailboxes"][0]["password_hash"] == saved_hash
                )
                replies = {
                    box["local"]: box["vacation"]
                    for box in record.applied_config["mailboxes"]
                }
                assert replies == {"support": "Away", "billing": None}
                notice = db.scalars(
                    select(OutboxEmail).where(
                        OutboxEmail.template == "cpanel_mail_reset"
                    )
                ).one()
                assert notice.context == {"mailboxes": [f"billing@{domain}"]}
                assert db.get_one(DnsZone, domain).records[0]["value"] == "192.0.2.10"
                events = db.scalars(
                    select(AuditLog).where(
                        AuditLog.action.in_(
                            [
                                "cpanel.ssl",
                                "mail.authorize",
                                "account.cron_jobs.update",
                                "dns.change",
                            ],
                        )
                    )
                ).all()
                assert len(events) >= 4 and all(event.user_id == 3 for event in events)

    asyncio.run(scenario())


def test_admin_clear_explicitly_abandons_failed_mail_import(app: FastAPI) -> None:
    engine = app.state.db
    settings = app.state.settings
    settings.mail_hosting = True
    domain = "abandon.example.net"
    with Session(engine) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain=domain, php_version="8.3"))
    with Session(engine) as db:
        child_id = mail.queue_cpanel_import(
            db,
            1,
            mail.MailEdit(
                revision=0,
                mailboxes=[mail.MailboxEdit(local="support", quota_mb=20)],
                forwarders=[],
                catch_all=None,
            ),
            {},
            {"domain": domain, "archive": "a" * 32, "digest": DIGEST},
            settings=settings,
            import_id=100,
            account_id=1,
            actor_id=3,
            ip="192.0.2.3",
        )
    child = jobs.claim_next_job(engine, include_kind=mail.APPLY)
    assert child is not None and child.id == child_id
    jobs.finish_job(engine, child.id, jobs.JobOutcome(error="Maildir copy failed."))
    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    cleared = admin.post(
        "/api/admin/mail/1/clear", json={"revision": 1, "confirm_delete_messages": True}
    )
    assert cleared.status_code == 202, cleared.text
    with Session(engine) as db:
        record = db.get_one(MailSettings, 1)
        assert record.revision == 2
        assert record.job_id != child_id
        assert not mail.MailConfig.model_validate(record.config).has_entries()
        assert "cpanel" not in db.get_one(Job, record.job_id).params


def test_preview_checks_existing_account_destinations(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    inspection = imports.Inspection(
        digest=DIGEST,
        inventory=imports.Inventory(
            source_user="legacy",
            sites=[
                imports.SourceSite(
                    domain="blog.example.net",
                    aliases=[],
                    docroot="public_html",
                    php="8.2",
                )
            ],
            databases=[],
            unsupported=[],
            file_bytes=100,
            file_entries=4,
            skipped_links=0,
        ),
    )
    request = imports.PreviewRequest(
        archive="a" * 32,
        target=imports.ExistingTarget(kind="existing", account_id=1),
    )
    engine = app.state.db
    with Session(engine) as db, db.begin():
        db.add(Site(id=3, account_id=1, domain="alice.example.net", php_version="8.3"))

    def preview() -> imports.ImportPreview:
        with Session(engine, expire_on_commit=False) as db:
            return imports._preview(
                db, app.state.agent, app.state.settings, request, inspection
            )

    async def run() -> None:
        async with fake_agent.serve():
            fake_agent.queue_result(
                {"php_versions": ["8.2", "8.3"], "php_default": "8.2"}
            )
            fake_agent.queue_result({"uid": 1200})
            fake_agent.queue_error(
                "command_failed", "The destination contains different files."
            )
            report = await asyncio.to_thread(preview)
            assert report.php_version == "8.3"
            assert report.conflicts == ["The destination contains different files."]
            assert fake_agent.calls[-1]["op"] == "backup.cpanel_files"
            assert fake_agent.calls[-1]["params"] == {
                "archive": request.archive,
                "digest": DIGEST,
                "user": "alice",
                "account_uid": 1200,
                "check_only": True,
            }

    asyncio.run(run())
