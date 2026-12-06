import asyncio
import hashlib
import sys
from collections.abc import Iterator
from contextlib import ExitStack
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from stat import S_IFDIR, S_IFREG
from types import SimpleNamespace
from typing import Self

import pytest
from botocore.stub import ANY, Stubber
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as app  # noqa: PLC0414 - pytest fixture re-export

from lpanel.agent import AgentClient
from lpanel.db import db_path, write_transaction
from lpanel.models import (
    Account,
    AccountBackup,
    AccountBackupSchedule,
    Database,
    Job,
    Setting,
    Site,
)
from lpanel.routers.client import backups as download_routes
from lpanel.services import backup_targets, backups, jobs

ARCHIVE = "64ef1459562c47ac90a0a1ae35bd3d1c"
PASSWORD = "test database password"
ADMIN_ORIGIN = "https://admin.example.test"
SECRET = "test-secret"


def test_restore_status_reports_the_live_reason_to_each_panel(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    admin = TestClient(app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    client = TestClient(app, base_url=ORIGIN, headers=headers())
    anonymous = TestClient(app, base_url=ORIGIN)
    admin_path = "/api/admin/backups/database-restore-status"
    client_path = "/api/client/backups/database-restore-status"
    assert anonymous.get(client_path).status_code == 401
    assert client.get(admin_path).status_code == 403

    datadir = "/var/lib/mariadb"
    statuses = [
        {
            "datadir": datadir,
            "reason": f"an enforced XFS project quota is unavailable on {datadir}",
        },
        {"datadir": datadir, "reason": None},
    ]

    async def run() -> None:
        async with fake_agent.serve():
            for status in statuses:
                for browser, path in ((admin, admin_path), (client, client_path)):
                    fake_agent.queue_result(status)
                    response = await asyncio.to_thread(browser.get, path)
                    assert response.status_code == 200, response.text
                    assert response.json() == status

    asyncio.run(run())


def test_client_backup_and_restore_are_scoped_and_use_agent(
    app: FastAPI,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(backups, "STORAGE_DIR", tmp_path)
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    engine = app.state.db
    path = db_path(app.state.settings.db_url)
    target = backup_targets.S3Config(
        kind="s3", bucket="account-copies", access_key="fake", secret_key="fake"
    )
    with Session(engine) as db:
        backups.set_remote(db, target, SECRET, user_id=1, ip="127.0.0.1")

    uploads: list[tuple[bytes, str, int]] = []

    async def upload(
        worker_engine: Engine,
        selected: backups.RemoteConfiguration,
        account_id: int,
        archive_id: str,
        size: int,
        *,
        verify_existing: bool = False,
    ) -> None:
        assert worker_engine is engine and selected.config == target
        with backups.open_archive(account_id, archive_id, size) as source:
            uploads.append(
                (source.read(), backups.filename(account_id, archive_id), size)
            )

    monkeypatch.setattr(backups, "_upload", upload)
    with Session(engine) as db, db.begin():
        db.add(
            Site(
                account_id=1,
                domain="alice.example.test",
                aliases=["alias.example.test"],
                pointers=["parked.example.test"],
                php_version="8.3",
            )
        )
        db.add(Database(id=3, account_id=1, name="alice_blog", db_user="alice_writer"))
        db.add(
            Database(id=4, account_id=1, name="alice_events", db_user="alice_events")
        )
        db.add(
            Database(
                id=5,
                account_id=1,
                name="alice_pg",
                db_user="alice_pg",
                engine="postgresql",
            )
        )

    assert browser.post("/api/client/backups/2").status_code == 404
    assert (
        TestClient(app, base_url=ORIGIN)
        .post("/api/client/backups/1", headers={"Cookie": headers()["Cookie"]})
        .status_code
        == 403
    )
    queued = browser.post("/api/client/backups/1")
    assert queued.status_code == 202, queued.text
    assert browser.post("/api/client/backups/1").status_code == 409
    assert [account["id"] for account in browser.get("/api/client/backups").json()] == [
        "1"
    ]

    job = jobs.claim_next_job(engine, include_kind=backups.KIND)
    assert job is not None and str(job.id) == queued.json()["job_id"]
    archive = job.params["archive"]
    assert isinstance(archive, str)
    filename = tmp_path / backups.filename(1, archive)
    payload = b"fake gzip archive"
    filename.write_bytes(payload)
    filename.chmod(0o640)
    fake_agent.queue_result({"uid": 1200})
    quota_warning = "an enforced XFS project quota is unavailable on /var/lib/mysql"
    dump_warning = "the dump contains triggers, routines, events, or other SQL requiring a custom delimiter"
    fake_agent.queue_result(
        {
            "size_bytes": len(payload),
            "databases": [
                {
                    "id": 3,
                    "name": "alice_blog",
                    "db_user": "alice_writer",
                    "restore_storage_warning": quota_warning,
                },
                {
                    "id": 4,
                    "name": "alice_events",
                    "db_user": "alice_events",
                    "restore_unsupported_reason": dump_warning,
                },
                {
                    "id": 5,
                    "name": "alice_pg",
                    "db_user": "alice_pg",
                    "engine": "postgresql",
                },
            ],
        }
    )

    async def run_job(job: Job) -> None:
        async with fake_agent.serve():
            outcome = await backups.run_job(
                engine,
                AgentClient(fake_agent.socket_path),
                path,
                SECRET,
                app.state.license,
                job,
            )
        assert outcome.error is None, outcome
        jobs.finish_job(engine, job.id, outcome)

    asyncio.run(run_job(job))
    create = fake_agent.calls[-1]
    assert create["op"] == "backup.create"
    assert create["params"]["account_uid"] == 1200
    assert create["params"]["disk_mb"] > 0
    assert create["params"]["sites"] == [
        {
            "domain": "alice.example.test",
            "aliases": ["alias.example.test"],
            "pointers": ["parked.example.test"],
            "php_version": "8.3",
            "ssl_enabled": False,
        }
    ]
    assert create["params"]["databases"] == [
        {"id": 3, "name": "alice_blog", "db_user": "alice_writer"},
        {"id": 4, "name": "alice_events", "db_user": "alice_events"},
        {"id": 5, "name": "alice_pg", "db_user": "alice_pg", "engine": "postgresql"},
    ]
    assert not uploads
    inventory = browser.get("/api/client/backups").json()
    assert inventory[0]["backups"][0]["remote_status"] == "pending"
    saved_databases = inventory[0]["backups"][0]["databases"]
    assert saved_databases[0]["restore_storage_warning"] == quota_warning
    assert saved_databases[1]["restore_unsupported_reason"] == dump_warning
    assert saved_databases[2]["restore_unsupported_reason"] is None

    async def upload_pending(archive_id: str) -> None:
        worker = asyncio.create_task(
            backups.run_remote(engine, db_path(app.state.settings.db_url), SECRET)
        )
        try:
            async with asyncio.timeout(3):
                while True:
                    with Session(engine) as db:
                        saved = db.get_one(AccountBackup, archive_id)
                        if saved.remote_status != "pending":
                            break
                    await asyncio.sleep(0.01)
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(upload_pending(archive))
    assert uploads == [(payload, filename.name, len(payload))]
    assert (
        browser.get("/api/client/backups").json()[0]["backups"][0]["remote_status"]
        == "uploaded"
    )

    download_url = f"/api/client/backups/1/{archive}/download"
    restore_url = f"/api/client/backups/1/{archive}/restore"
    assert browser.get(download_url).content == payload
    assert browser.get(download_url).headers["cache-control"] == "no-store"
    with app.state.backup_downloads.slot(1):
        assert browser.get(download_url).status_code == 429
        assert browser.get(download_url, headers=headers("bob")).status_code == 404
    assert (
        browser.get(
            f"/api/client/backups/2/{archive}/download", headers=headers("bob")
        ).status_code
        == 404
    )
    assert browser.post(restore_url, headers=headers("bob"), json={}).status_code == 404
    assert (
        browser.post(
            restore_url, json={"database_id": "2", "password": PASSWORD}
        ).status_code
        == 404
    )

    unsupported = browser.post(
        restore_url, json={"database_id": "4", "password": PASSWORD}
    )
    assert unsupported.status_code == 409
    assert dump_warning in unsupported.text

    restore = browser.post(restore_url, json={"database_id": "3", "password": PASSWORD})
    assert restore.status_code == 202, restore.text
    restore_job = jobs.claim_next_job(engine, include_kind=backups.KIND)
    assert restore_job is not None
    assert "credential" in restore_job.params
    assert PASSWORD not in repr(restore_job.params)
    fake_agent.queue_result({"uid": 1200})
    fake_agent.queue_result({})
    asyncio.run(run_job(restore_job))
    call = fake_agent.calls[-1]
    assert call["op"] == "backup.restore"
    assert call["params"]["database"] == {
        "id": 3,
        "name": "alice_blog",
        "db_user": "alice_writer",
    }
    assert call["params"]["password"] == PASSWORD
    with Session(engine) as db:
        stored = db.get(Job, restore_job.id)
        assert stored is not None and "credential" not in stored.params

    restore = browser.post(restore_url, json={"database_id": "5", "password": PASSWORD})
    assert restore.status_code == 202, restore.text
    restore_job = jobs.claim_next_job(engine, include_kind=backups.KIND)
    assert restore_job is not None
    fake_agent.queue_result({"uid": 1200})
    fake_agent.queue_result({})
    asyncio.run(run_job(restore_job))
    assert fake_agent.calls[-1]["params"]["database"] == {
        "id": 5,
        "name": "alice_pg",
        "db_user": "alice_pg",
        "engine": "postgresql",
    }

    restore = browser.post(restore_url, json={})
    assert restore.status_code == 202, restore.text
    restore_job = jobs.claim_next_job(engine, include_kind=backups.KIND)
    assert restore_job is not None
    fake_agent.queue_result({"uid": 1200})
    fake_agent.queue_result({})
    asyncio.run(run_job(restore_job))
    assert fake_agent.calls[-1]["params"] == {
        "account_id": 1,
        "account_uid": 1200,
        "archive": archive,
        "user": "alice",
    }

    queued = browser.post("/api/client/backups/1")
    assert queued.status_code == 202, queued.text
    delta_job = jobs.claim_next_job(engine, include_kind=backups.KIND)
    assert delta_job is not None
    delta = delta_job.params["archive"]
    assert isinstance(delta, str)
    delta_path = tmp_path / backups.filename(1, delta)
    delta_path.write_bytes(b"delta")
    delta_path.chmod(0o640)
    fake_agent.queue_result({"uid": 1200})
    fake_agent.queue_result({"size_bytes": 5, "base_archive": archive, "databases": []})
    asyncio.run(run_job(delta_job))
    assert fake_agent.calls[-1]["params"]["base_archive"] == archive
    assert browser.get("/api/client/backups").json()[0]["backups"][0][
        "base_archive"
    ] == (archive)
    uploads.clear()
    asyncio.run(upload_pending(delta))
    assert uploads == [
        (payload, filename.name, len(payload)),
        (b"delta", delta_path.name, 5),
    ]


def test_schedules_keep_newest_archives_and_retire_deleted_accounts(
    app: FastAPI,
) -> None:
    admin = TestClient(app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    spoofed = TestClient(app, base_url=ORIGIN, headers=headers("admin"))
    config = {"frequency": "weekly", "keep": 2}
    assert spoofed.put("/api/admin/backups/schedules/1", json=config).status_code == 403
    response = admin.put("/api/admin/backups/schedules/1", json=config)
    assert response.status_code == 200, response.text
    engine = app.state.db
    current = backups.now()
    with Session(engine, expire_on_commit=False) as db, write_transaction(db):
        schedule = db.get(AccountBackupSchedule, 1)
        assert schedule is not None and schedule.next_run_at is not None
        assert schedule.next_run_at > current + timedelta(days=6)
        schedule.next_run_at = current - timedelta(minutes=1)
        archives = []
        for _ in range(4):
            job = Job(kind=backups.KIND, status="ok", params={}, account_id=1)
            db.add(job)
            db.flush()
            archive = AccountBackup(
                id=f"{job.id:032x}",
                account_id=1,
                job_id=job.id,
                databases=[],
                size_bytes=100,
                remote_status="disabled",
            )
            db.add(archive)
            archives.append(archive.id)

    pruned = backups._maintenance(engine, current, False)
    assert pruned == [(1, archive) for archive in reversed(archives[:2])]
    for _, archive_id in pruned:
        backups._finish_prune(engine, archive_id)

    assert backups._maintenance(engine, current, True) == []
    assert backups._maintenance(engine, current, True) == []
    with Session(engine) as db:
        schedule = db.get(AccountBackupSchedule, 1)
        assert schedule is not None and schedule.next_run_at == current + timedelta(
            weeks=1
        )
        queued = db.scalars(
            select(Job).where(Job.kind == backups.KIND, Job.status == "queued")
        ).all()
        assert len(queued) == 1 and queued[0].account_id == 1
        queued[0].status = "failed"
        account = db.get(Account, 1)
        assert account is not None
        db.delete(account)
        db.commit()
    pruned = backups._maintenance(engine, current, True)
    assert archives[2] in {archive_id for _, archive_id in pruned}
    assert archives[3] not in {archive_id for _, archive_id in pruned}
    for _, archive_id in pruned:
        backups._finish_prune(engine, archive_id)
    assert backups._maintenance(engine, current, True) == [(1, archives[3])]


def test_retention_protects_the_full_until_the_last_incremental_is_deleted(
    app: FastAPI,
) -> None:
    engine = app.state.db
    current = backups.now()
    full, first, last = [f"{value:032x}" for value in range(3)]
    with Session(engine) as db, write_transaction(db):
        db.add(AccountBackupSchedule(account_id=1, frequency="disabled", keep=1))
        for archive_id, base in [(full, None), (first, full), (last, full)]:
            job = Job(kind=backups.KIND, status="ok", params={}, account_id=1)
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive_id,
                    account_id=1,
                    job_id=job.id,
                    base_archive=base,
                    databases=[],
                    size_bytes=100,
                    remote_status="disabled",
                )
            )
    assert backups._maintenance(engine, current, False) == [(1, first)]
    # An in-use or interrupted deletion leaves the dependency intact.
    assert backups._maintenance(engine, current, False) == [(1, first)]
    backups._finish_prune(engine, first)
    assert backups._maintenance(engine, current, False) == []
    with Session(engine) as db, write_transaction(db):
        account = db.get(Account, 1)
        assert account is not None
        job = backups.queue_backup(db, account, None, None)
        replacement = db.scalar(
            select(AccountBackup).where(AccountBackup.job_id == job.id)
        )
        assert replacement is not None and replacement.base_archive is None
        job.status = "ok"
        replacement.size_bytes = 100
    assert backups._maintenance(engine, current, False) == [(1, last)]
    assert backups._maintenance(engine, current, False) == [(1, last)]
    backups._finish_prune(engine, last)
    assert backups._maintenance(engine, current, False) == [(1, full)]


@pytest.mark.parametrize(
    ("full_age", "point_count", "incremental"),
    [
        (timedelta(days=1), 1, True),
        (timedelta(days=1), backups.MAX_POINTS_PER_FULL, False),
        (backups.MAX_FULL_AGE + timedelta(seconds=1), 1, False),
    ],
)
def test_backup_queue_rotates_the_full_by_count_and_age(
    app: FastAPI, full_age: timedelta, point_count: int, incremental: bool
) -> None:
    current = backups.now()
    full = f"{0:032x}"
    with Session(app.state.db) as db, write_transaction(db):
        db.add(AccountBackupSchedule(account_id=1, frequency="disabled", keep=30))
        for index in range(point_count):
            job = Job(
                kind=backups.KIND,
                status="ok",
                account_id=1,
                params={},
                created_at=current - full_age if index == 0 else current,
            )
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=f"{index:032x}",
                    account_id=1,
                    job_id=job.id,
                    base_archive=full if index else None,
                    databases=[],
                    size_bytes=100,
                    remote_status="disabled",
                )
            )
        account = db.get(Account, 1)
        assert account is not None
        job = backups.queue_backup(db, account, None, None)
        new = db.scalar(select(AccountBackup).where(AccountBackup.job_id == job.id))
        assert new is not None
        assert new.base_archive == (full if incremental else None)


def test_failed_incremental_attempts_keep_retrying_full_until_one_succeeds(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    engine = app.state.db
    browser = TestClient(app, base_url=ORIGIN, headers=headers())
    with Session(engine) as db, write_transaction(db):
        full = Job(kind=backups.KIND, status="ok", params={}, account_id=1)
        db.add(full)
        db.flush()
        db.add(
            AccountBackup(
                id=ARCHIVE,
                account_id=1,
                job_id=full.id,
                size_bytes=100,
                databases=[],
                remote_status="disabled",
            )
        )

    async def scenario() -> None:
        async with fake_agent.serve():
            for expected_base, succeeds in [
                (ARCHIVE, False),
                (None, False),
                (None, True),
            ]:
                reply = browser.post("/api/client/backups/1")
                assert reply.status_code == 202, reply.text
                job = jobs.claim_next_job(engine, include_kind=backups.KIND)
                assert job is not None
                archive = job.params["archive"]
                assert isinstance(archive, str)
                fake_agent.queue_result({"uid": 1200})
                if succeeds:
                    fake_agent.queue_result({"size_bytes": 100, "databases": []})
                else:
                    fake_agent.queue_error("internal", "request timed out")
                outcome = await backups.run_job(
                    engine,
                    AgentClient(fake_agent.socket_path),
                    db_path(app.state.settings.db_url),
                    SECRET,
                    app.state.license,
                    job,
                )
                assert fake_agent.calls[-1]["op"] == "backup.create"
                assert (
                    fake_agent.calls[-1]["params"].get("base_archive") == expected_base
                )
                assert outcome.error == (None if succeeds else "request timed out")
                jobs.finish_job(engine, job.id, outcome)
                if not succeeds:
                    # Scheduled retries can occur after retention prunes the failed row.
                    assert backups._maintenance(
                        engine, backups.now() + timedelta(days=2), False
                    ) == [(1, archive)]
                    backups._finish_prune(engine, archive)

            reply = browser.post("/api/client/backups/1")
            assert reply.status_code == 202, reply.text
            job = jobs.claim_next_job(engine, include_kind=backups.KIND)
            assert job is not None
            with Session(engine) as db:
                queued = db.get(AccountBackup, job.params["archive"])
                assert queued is not None and queued.base_archive == archive

    asyncio.run(scenario())


def test_slow_remote_upload_does_not_delay_another_accounts_local_backup(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = app.state.db
    target = backup_targets.S3Config(
        kind="s3", bucket="account-copies", access_key="fake", secret_key="fake"
    )
    with Session(engine) as db:
        backups.set_remote(db, target, SECRET, user_id=1, ip="127.0.0.1")
    with Session(engine) as db, write_transaction(db):
        previous = Job(kind=backups.KIND, status="ok", params={}, account_id=1)
        db.add(previous)
        db.flush()
        db.add(
            AccountBackup(
                id=ARCHIVE,
                account_id=1,
                job_id=previous.id,
                size_bytes=10,
                remote_status="pending",
                databases=[],
            )
        )
        account = db.get(Account, 2)
        assert account is not None
        queued = backups.queue_backup(db, account, None, None)
        job_id = queued.id

    async def scenario() -> None:
        entered = asyncio.Event()

        async def slow_upload(
            worker_engine: Engine,
            selected: backups.RemoteConfiguration,
            account_id: int,
            archive: str,
            size: int,
        ) -> None:
            assert worker_engine is engine
            if account_id == 2:
                return
            assert (selected.config, account_id, archive, size) == (
                target,
                1,
                ARCHIVE,
                10,
            )
            entered.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(backups, "_upload", slow_upload)
        worker = asyncio.create_task(
            backups.run_remote(engine, db_path(app.state.settings.db_url), SECRET)
        )
        try:
            await asyncio.wait_for(entered.wait(), timeout=3)
            job = jobs.claim_next_job(engine, include_kind=backups.KIND)
            assert job is not None and job.id == job_id
            fake_agent.queue_result({"uid": 1201})
            fake_agent.queue_result({"size_bytes": 15, "databases": []})
            async with fake_agent.serve():
                outcome = await asyncio.wait_for(
                    backups.run_job(
                        engine,
                        AgentClient(fake_agent.socket_path),
                        db_path(app.state.settings.db_url),
                        SECRET,
                        app.state.license,
                        job,
                    ),
                    timeout=3,
                )
            assert outcome.error is None, outcome
            jobs.finish_job(engine, job.id, outcome)
            assert fake_agent.calls[-1]["params"]["account_id"] == 2
            assert not worker.done()
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(scenario())
    with Session(engine) as db:
        previous = db.get(AccountBackup, ARCHIVE)
        assert previous is not None and previous.remote_status == "pending"


def test_retention_reaches_other_accounts_when_an_archive_is_in_use(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    engine = app.state.db
    other = "0123456789abcdef0123456789abcdef"
    with Session(engine) as db, write_transaction(db):
        for account_id, archive in [(1, ARCHIVE), (2, other)]:
            job = Job(kind=backups.KIND, status="ok", params={}, account_id=account_id)
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive,
                    account_id=account_id,
                    job_id=job.id,
                    size_bytes=10,
                    remote_status="disabled",
                    databases=[],
                    removing=True,
                )
            )

    async def scenario() -> None:
        fake_agent.queue_error("conflict", "archive is in use")
        fake_agent.queue_result({})
        stop = asyncio.Event()
        async with fake_agent.serve():
            task = asyncio.create_task(
                backups.run_schedule(
                    engine,
                    AgentClient(fake_agent.socket_path),
                    app.state.license,
                    stop,
                )
            )
            try:
                async with asyncio.timeout(3):
                    while True:
                        with Session(engine) as db:
                            if db.get(AccountBackup, other) is None:
                                break
                        await asyncio.sleep(0.01)
            finally:
                stop.set()
                await task

    asyncio.run(scenario())
    assert [call["params"]["account_id"] for call in fake_agent.calls] == [1, 2]
    with Session(engine) as db:
        assert db.get(AccountBackup, ARCHIVE) is not None


def test_remote_timeout_kills_the_transfer_process(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(backups, "STORAGE_DIR", tmp_path)
    file = tmp_path / backups.filename(1, ARCHIVE)
    file.write_bytes(b"test")
    file.chmod(0o640)
    target = backup_targets.S3Config(
        kind="s3", bucket="account-copies", access_key="fake", secret_key="fake"
    )
    engine = app.state.db
    with Session(engine) as db:
        backups.set_remote(db, target, SECRET, user_id=1, ip="127.0.0.1")
        selected = backups.remote_config(db, SECRET)
        assert selected is not None
    create_subprocess = asyncio.create_subprocess_exec
    children = []

    async def exercise() -> None:
        loop = asyncio.get_running_loop()
        real_time = loop.time
        advance = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_time() + advance)

        async def spawn(*args: str, **kwargs: object) -> asyncio.subprocess.Process:
            assert "fake" not in args
            child = await create_subprocess(
                sys.executable, "-c", "import time; time.sleep(60)", **kwargs
            )
            children.append(child)
            communicate = child.communicate

            async def expire_transfer() -> tuple[bytes, bytes]:
                nonlocal advance
                advance = backups.REMOTE_TIMEOUT + 1
                return await communicate()

            monkeypatch.setattr(child, "communicate", expire_transfer)
            return child

        monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
        with pytest.raises(TimeoutError):
            await backups._upload(engine, selected, 1, ARCHIVE, 4)

    asyncio.run(exercise())
    assert len(children) == 1 and children[0].returncode == -9


def test_target_credentials_are_encrypted_and_never_returned(app: FastAPI) -> None:
    browser = TestClient(app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    endpoint = "/api/admin/backups/target"
    payload = {
        "kind": "s3",
        "bucket": "account-copies",
        "endpoint": "https://storage.example.test",
        "access_key": "fake-access-key",
        "secret_key": "fake-secret-key",
    }
    reply = browser.put(endpoint, json=payload)
    assert reply.status_code == 200, reply.text
    assert "fake-access-key" not in reply.text and "fake-secret-key" not in reply.text
    assert browser.get(endpoint).json()["bucket"] == "account-copies"
    with Session(app.state.db) as db:
        stored = db.get(Setting, backup_targets.TARGET_SETTING)
        assert stored is not None and isinstance(stored.value, str)
        assert (
            "fake-secret-key" not in stored.value
            and "fake-access-key" not in stored.value
        )
        recovered = backups.remote_config(db, SECRET)
        assert recovered is not None and isinstance(
            recovered.config, backup_targets.S3Config
        )
        assert recovered.config.secret_key.get_secret_value() == "fake-secret-key"


def test_s3_upload_uses_a_verified_https_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[object] = []

    def upload(source: BytesIO, bucket: str, key: str) -> None:
        calls.append((source.read(), bucket, key))

    def client(service: str, **options: object) -> SimpleNamespace:
        calls.append((service, options["endpoint_url"], options["region_name"]))
        return SimpleNamespace(upload_fileobj=upload, close=lambda: None)

    monkeypatch.setattr(backup_targets.boto3, "client", client)
    target = backup_targets.target_config.validate_python(
        {
            "kind": "s3",
            "bucket": "remote-bucket",
            "prefix": "panel/test",
            "endpoint": "https://storage.example.test",
            "region": "eu-test-1",
            "access_key": "not-a-real-key",
            "secret_key": "not-a-real-secret",
        }
    )
    with BytesIO(b"archive") as source:
        backup_targets.remote_target(target).upload(source, f"{ARCHIVE}.tar.gz", 7)
    assert calls == [
        ("s3", "https://storage.example.test/", "eu-test-1"),
        (b"archive", "remote-bucket", f"panel/test/{ARCHIVE}.tar.gz"),
    ]


@pytest.fixture
def s3_requests(monkeypatch: pytest.MonkeyPatch) -> Iterator[Stubber]:
    client = backup_targets.boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="fake",
        aws_secret_access_key="fake",
        config=backup_targets.Config(request_checksum_calculation="when_required"),
    )
    monkeypatch.setattr(backup_targets.boto3, "client", lambda *_args, **_kw: client)
    with Stubber(client) as stub:
        yield stub
        stub.assert_no_pending_responses()


@pytest.mark.parametrize(
    ("remote_full", "has_digest", "lookup_denied", "remote_child", "child_race"),
    [
        (None, False, False, None, False),
        (b"full", True, False, None, False),
        (b"full", False, False, b"incremental", False),
        (b"fake", True, False, None, False),
        (b"fake", False, False, None, False),
        (b"full", True, True, None, False),
        (b"full", False, False, b"incremental", True),
        (b"full", False, False, b"decremental", True),
    ],
)
def test_remote_incremental_requires_an_identical_full_on_the_current_s3_target(
    app: FastAPI,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    s3_requests: Stubber,
    remote_full: bytes | None,
    has_digest: bool,
    lookup_denied: bool,
    remote_child: bytes | None,
    child_race: bool,
) -> None:
    engine = app.state.db
    child = "11111111111111111111111111111111"
    full_key, child_key = (
        f"copies/{backups.filename(1, item)}" for item in (ARCHIVE, child)
    )
    target = backup_targets.S3Config(
        kind="s3",
        bucket="account-copies",
        prefix="copies",
        access_key="fake",
        secret_key="fake",
    )
    with Session(engine) as db:
        backups.set_remote(db, target, SECRET, user_id=1, ip="127.0.0.1")
    monkeypatch.setattr(backups, "STORAGE_DIR", tmp_path)
    with Session(engine) as db, write_transaction(db):
        for archive, data in [(ARCHIVE, b"full"), (child, b"incremental")]:
            path = tmp_path / backups.filename(1, archive)
            path.write_bytes(data)
            path.chmod(0o640)
            job = Job(kind=backups.KIND, status="ok", params={}, account_id=1)
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive,
                    account_id=1,
                    job_id=job.id,
                    base_archive=ARCHIVE if archive == child else None,
                    size_bytes=len(data),
                    databases=[],
                    remote_status="pending" if archive == child else "uploaded",
                )
            )

    def read_object(
        key: str, content: bytes | None, metadata: dict[str, str] | None = None
    ) -> None:
        params = {"Bucket": target.bucket, "Key": key}
        if content is None:
            # With object-scoped credentials a missing key also returns 403.
            s3_requests.add_client_error(
                "get_object",
                "AccessDenied",
                http_status_code=403,
                expected_params=params,
            )
        else:
            s3_requests.add_response(
                "get_object",
                {
                    "ContentLength": len(content),
                    "Body": BytesIO(content),
                    "Metadata": metadata or {},
                },
                params,
            )

    def create_object(key: str, *, conflict: bool = False) -> None:
        params = {"Bucket": target.bucket, "Key": key, "IfNoneMatch": "*", "Body": ANY}
        if conflict:
            s3_requests.add_client_error(
                "put_object",
                "PreconditionFailed",
                http_status_code=412,
                expected_params=params,
            )
        else:
            s3_requests.add_response("put_object", {}, params)

    metadata = (
        {"lpanel-sha256": hashlib.sha256(b"full").hexdigest()} if has_digest else {}
    )
    read_object(full_key, None if lookup_denied else remote_full, metadata)
    if lookup_denied or remote_full is None:
        create_object(full_key, conflict=lookup_denied)
        read_object(full_key, None if lookup_denied else b"full")
    if not lookup_denied and remote_full != b"fake":
        read_object(child_key, None if child_race else remote_child)
        if remote_child is None or child_race:
            create_object(child_key, conflict=child_race)
            read_object(child_key, remote_child or b"incremental")

    async def upload(
        worker_engine: Engine,
        selected: backups.RemoteConfiguration,
        account_id: int,
        archive_id: str,
        size: int,
        *,
        verify_existing: bool,
    ) -> None:
        with backups.open_archive(account_id, archive_id, size) as source:
            assert worker_engine is engine
            backup_targets.remote_target(selected.config).upload(
                source,
                backups.filename(account_id, archive_id),
                size,
                verify_existing=verify_existing,
            )

    monkeypatch.setattr(backups, "_upload", upload)

    async def scenario() -> None:
        worker = asyncio.create_task(
            backups.run_remote(engine, db_path(app.state.settings.db_url), SECRET)
        )
        try:
            async with asyncio.timeout(3):
                while True:
                    with Session(engine) as db:
                        if db.get_one(AccountBackup, child).remote_status != "pending":
                            break
                    await asyncio.sleep(0.01)
        finally:
            worker.cancel()
            with pytest.raises(asyncio.CancelledError):
                await worker

    asyncio.run(scenario())
    with Session(engine) as db:
        saved = db.get(AccountBackup, child)
        assert saved is not None
        assert saved.remote_status == (
            "failed"
            if lookup_denied or remote_full == b"fake" or remote_child == b"decremental"
            else "uploaded"
        )


def test_s3_verified_multipart_upload_creates_key_conditionally(
    s3_requests: Stubber,
) -> None:
    target = backup_targets.S3Config(
        kind="s3", bucket="account-copies", access_key="fake", secret_key="fake"
    )
    data = b"a" * (8 * 1024 * 1024)  # Default managed-transfer multipart threshold.
    filename = f"{ARCHIVE}.tar.gz"
    key = {"Bucket": target.bucket, "Key": filename}
    part = {"ETag": '"archive-part"'}
    s3_requests.add_client_error(
        "get_object", "NoSuchKey", http_status_code=404, expected_params=key
    )
    s3_requests.add_response("create_multipart_upload", {"UploadId": "upload"}, key)
    s3_requests.add_response(
        "upload_part", part, {**key, "UploadId": "upload", "PartNumber": 1, "Body": ANY}
    )
    s3_requests.add_response(
        "complete_multipart_upload",
        {},
        {
            **key,
            "UploadId": "upload",
            "IfNoneMatch": "*",
            "MultipartUpload": {"Parts": [{**part, "PartNumber": 1}]},
        },
    )
    s3_requests.add_response(
        "get_object", {"ContentLength": len(data), "Body": BytesIO(data)}, key
    )
    with BytesIO(data) as source:
        backup_targets.remote_target(target).upload(
            source, filename, len(data), verify_existing=True
        )


@pytest.mark.parametrize(
    ("protect_upload", "existing_data", "verify_existing"),
    [
        (True, None, False),
        (False, None, False),
        (True, None, True),
        (True, b"archive", True),
        (True, b"corrupt", True),
    ],
)
def test_sftp_upload_pins_the_host_key_and_renames_completed_archive(
    monkeypatch: pytest.MonkeyPatch,
    protect_upload: bool,
    existing_data: bytes | None,
    verify_existing: bool,
) -> None:
    calls = []
    filename = f"{ARCHIVE}.tar.gz"
    final = f"/copies/{filename}"
    key = SimpleNamespace(asbytes=lambda: b"test public host key")
    fingerprint = (
        backup_targets.base64.b64encode(
            backup_targets.hashlib.sha256(key.asbytes()).digest()
        )
        .decode()
        .rstrip("=")
    )

    class Remote:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def set_missing_host_key_policy(
            self, policy: backup_targets.HostKeyPin
        ) -> None:
            with pytest.raises(backup_targets.paramiko.SSHException):
                policy.missing_host_key(
                    self,
                    "backup.example.test",
                    SimpleNamespace(asbytes=lambda: b"different"),
                )
            policy.missing_host_key(self, "backup.example.test", key)

        def connect(self, host: str, **kwargs: object) -> None:
            calls.append((host, kwargs["allow_agent"], kwargs["look_for_keys"]))

        def open_sftp(self) -> "Remote":
            return self

        def get_channel(self) -> "Remote":
            return self

        def settimeout(self, value: float) -> None:
            assert value > 0

        def normalize(self, path: str) -> str:
            return path

        def lstat(self, path: str) -> SimpleNamespace:
            if path in ("/copies", "/"):
                return SimpleNamespace(st_mode=S_IFDIR | 0o755)
            if path == self.private:
                return SimpleNamespace(st_mode=S_IFDIR | 0o700)
            if path == final and existing_data is not None:
                return self.stat()
            raise FileNotFoundError(path)

        private = ""
        mode = 0o644 if existing_data is None else 0o600
        data = existing_data or b""
        offset = 0

        def mkdir(self, path: str, mode: int) -> None:
            assert mode == 0o700
            self.private = path

        def open(self, path: str, mode: str) -> Self:
            if path == final:
                assert mode == "rb"
                assert existing_data is not None
            else:
                assert self.private and path == f"{self.private}/{filename}"
                assert mode == ("w+x" if verify_existing else "wx")
            return self

        def chmod(self, mode: int) -> None:
            assert mode == 0o600
            if protect_upload:
                self.mode = mode

        def stat(self) -> SimpleNamespace:
            return SimpleNamespace(st_mode=S_IFREG | self.mode, st_size=len(self.data))

        def set_pipelined(self) -> None:
            assert self.mode == 0o600

        def write(self, data: bytes) -> None:
            assert self.mode == 0o600
            self.data += data
            calls.append((data,))

        def flush(self) -> None:
            pass

        def seek(self, offset: int) -> None:
            self.offset = offset

        def read(self, count: int) -> bytes:
            data = self.data[self.offset : self.offset + count]
            self.offset += len(data)
            if data:
                calls.append(("read", data))
            return data

        def rename(self, temporary: str, destination: str) -> None:
            assert self.data == b"archive"
            assert temporary == f"{self.private}/{filename}"
            assert destination == final
            calls.append((destination,))

        def remove(self, path: str) -> None:
            assert path == f"{self.private}/{filename}"

        def rmdir(self, path: str) -> None:
            assert path == self.private

    monkeypatch.setattr(backup_targets.paramiko, "SSHClient", Remote)
    target = backup_targets.target_config.validate_python(
        {
            "kind": "sftp",
            "host": "backup.example.test",
            "prefix": "/copies",
            "username": "test",
            "password": "not-a-real-password",
            "fingerprint": f"SHA256:{fingerprint}",
        }
    )
    with BytesIO(b"archive") as source:
        adapter = backup_targets.remote_target(target)
        if not protect_upload:
            with pytest.raises(OSError, match="permissions"):
                adapter.upload(source, filename, 7, verify_existing=verify_existing)
            assert source.tell() == 0
            assert calls[1:] == []
        elif existing_data == b"corrupt":
            with pytest.raises(OSError, match="does not match"):
                adapter.upload(source, filename, 7, verify_existing=verify_existing)
            assert calls[1:] == [("read", existing_data)]
        else:
            adapter.upload(source, filename, 7, verify_existing=verify_existing)
            reads = [("read", b"archive")] if verify_existing else []
            if existing_data is None:
                assert calls[1:] == [(b"archive",), *reads, (final,)]
            else:
                assert calls[1:] == reads
    assert calls[0] == ("backup.example.test", False, False)


def test_byte_retention_keeps_last_verified_archive_until_replacement(
    app: FastAPI,
) -> None:
    engine = app.state.db
    current = backups.now()
    ids = [f"{index:032x}" for index in range(3)]
    with Session(engine) as db, write_transaction(db):
        for archive_id in ids[:2]:
            ok = archive_id == ids[0]
            job = Job(
                kind=backups.KIND,
                status="ok" if ok else "failed",
                params={"storage_limit": 1024, "storage_bytes": 800},
                account_id=1,
            )
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive_id,
                    account_id=1,
                    job_id=job.id,
                    databases=[],
                    size_bytes=768 if ok else None,
                    remote_status="disabled",
                )
            )
    assert backups._maintenance(engine, current, False) == []

    with Session(engine) as db, write_transaction(db):
        job = Job(
            kind=backups.KIND,
            status="ok",
            params={"storage_limit": 1024, "storage_bytes": 800},
            account_id=1,
        )
        db.add(job)
        db.flush()
        db.add(
            AccountBackup(
                id=ids[2],
                account_id=1,
                job_id=job.id,
                databases=[],
                size_bytes=768,
                remote_status="disabled",
            )
        )
    assert backups._maintenance(engine, current, False) == [(1, ids[0])]
    with Session(engine) as db:
        assert backups.ready_archive(db, 1, ids[2]).size_bytes == 768


@pytest.mark.parametrize("disconnected", [True, False])
def test_download_releases_slot_and_archive_on_disconnect_or_deadline(
    monkeypatch: pytest.MonkeyPatch, disconnected: bool
) -> None:
    limiter = backups.DownloadLimiter()
    source = BytesIO(b"held by slow client")

    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        real_time = loop.time
        advance = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_time() + advance)
        started = asyncio.Event()
        disconnect = asyncio.Event()

        async def receive() -> dict[str, str]:
            await disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            if message["type"] == "http.response.body":
                started.set()
                await asyncio.Event().wait()

        monkeypatch.setattr(backups, "open_archive", lambda *_args: source)
        response = download_routes.ArchiveDownload(
            1, ARCHIVE, len(source.getvalue()), limiter, 1
        )
        task = asyncio.create_task(
            response({"type": "http", "asgi": {"spec_version": "2.4"}}, receive, send)
        )
        await asyncio.wait_for(started.wait(), timeout=10)
        assert not source.closed
        with pytest.raises(backups.DownloadLimit) as busy, limiter.slot(1):
            pass
        assert busy.value.status_code == 429
        with limiter.slot(2):
            pass

        if disconnected:
            disconnect.set()
        else:
            advance = download_routes.DOWNLOAD_TIMEOUT + 1

        done, _ = await asyncio.wait({task}, timeout=10)
        assert task in done
        if disconnected:
            task.result()
        else:
            with pytest.raises(TimeoutError):
                task.result()
        assert source.closed
        with limiter.slot(1):
            pass

    asyncio.run(scenario())


def test_download_limiter_reserves_capacity_for_other_clients() -> None:
    limiter = backups.DownloadLimiter()
    with ExitStack() as resources:
        for user_id in range(8):
            resources.enter_context(limiter.slot(user_id))
        with pytest.raises(backups.DownloadLimit) as full, limiter.slot(8):
            pass
        assert full.value.status_code == 503
    with limiter.slot(8):
        pass
