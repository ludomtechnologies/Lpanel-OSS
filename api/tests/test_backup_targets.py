import asyncio
import hashlib
import json
import ssl
import sys
from collections.abc import Awaitable, Callable
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from socket import socket
from threading import Event
from typing import BinaryIO
from unittest.mock import MagicMock, Mock
from urllib.parse import parse_qs

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as app  # noqa: PLC0414 - pytest fixture re-export

from lpanel.db import db_path, write_transaction
from lpanel.models import (
    Account,
    AccountBackup,
    AccountBackupSchedule,
    AuditLog,
    Job,
    NotificationDelivery,
    Plan,
    RemoteBackupCopy,
    Setting,
    User,
)
from lpanel.services import backup_targets, backups

ARCHIVE = "a" * 32
CHILD = "b" * 32
REPLACEMENT = "c" * 32
NAME = f"1-{ARCHIVE}.tar.gz"
PART = f".{NAME}.part"
SOURCE = b"archive contents"
PASSWORD = "example-ftp-password"
DRIVE_PAYLOAD = {
    "kind": "drive",
    "client_id": "panel.apps.googleusercontent.com",
    "client_secret": "example-oauth-secret",
    "refresh_token": "example-refresh-token",
    "folder_id": "drive-folder",
}


def ftp_payload(kind: str) -> dict[str, str]:
    return {
        "kind": kind,
        "host": "backup.example.test",
        "prefix": "/archives",
        "username": "backups",
        "password": PASSWORD,
    }


def add_offsite_archive(
    db: Session,
    account_id: int,
    archive_id: str,
    *,
    size: int = len(SOURCE),
    status: str = "pending",
    base: str | None = None,
) -> AccountBackup:
    job = Job(
        kind=backups.KIND,
        account_id=account_id,
        params={},
        status="ok",
        result={"remote_status": status},
    )
    db.add(job)
    db.flush()
    archive = AccountBackup(
        id=archive_id,
        account_id=account_id,
        job_id=job.id,
        databases=[],
        size_bytes=size,
        base_archive=base,
        remote_status=status,
    )
    db.add(archive)
    return archive


def configure_s3(engine: Engine) -> None:
    target = backup_targets.S3Config(
        kind="s3", bucket="account-copies", access_key="fake", secret_key="fake"
    )
    with Session(engine) as db:
        backups.set_remote(db, target, "test-secret", 3, "127.0.0.1")


def test_remote_worker_rotates_accounts_and_bounds_a_stalled_transfer(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = app.state.db
    configure_s3(engine)
    with Session(engine) as db, write_transaction(db):
        add_offsite_archive(db, 1, ARCHIVE)
        add_offsite_archive(db, 1, CHILD)
        add_offsite_archive(db, 2, REPLACEMENT)

    assert backups._next_upload(engine, after_account=1) == (
        2,
        REPLACEMENT,
        len(SOURCE),
    )
    assert backups._next_upload(engine, after_account=2) == (1, ARCHIVE, len(SOURCE))

    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        real_time = loop.time
        advance = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_time() + advance)
        stalled = asyncio.Event()
        stopped = asyncio.Event()
        progressed = asyncio.Event()
        later = asyncio.Event()

        async def upload(
            engine: Engine,
            target: backups.RemoteConfiguration,
            account_id: int,
            archive_id: str,
            size: int,
        ) -> None:
            if archive_id == ARCHIVE:
                stalled.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    stopped.set()
            elif archive_id == REPLACEMENT:
                await stalled.wait()
                assert not stopped.is_set()
                progressed.set()
            else:
                assert account_id == 1 and stopped.is_set() and progressed.is_set()
                later.set()

        monkeypatch.setattr(backups, "_upload", upload)
        worker = asyncio.create_task(
            backups.run_remote(
                engine, db_path(app.state.settings.db_url), "test-secret"
            )
        )
        try:
            await asyncio.wait_for(progressed.wait(), timeout=10)
            advance = backups.REMOTE_TIMEOUT + 1
            await asyncio.wait_for(later.wait(), timeout=10)
            expected_statuses = ("failed", "uploaded")
            deadline = loop.time() + 10
            while True:
                with Session(engine) as db:
                    statuses = (
                        db.get_one(AccountBackup, ARCHIVE).remote_status,
                        db.get_one(AccountBackup, REPLACEMENT).remote_status,
                    )
                if statuses == expected_statuses or loop.time() >= deadline:
                    break
                await asyncio.sleep(0.02)
            assert statuses == expected_statuses
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(scenario())


@pytest.mark.parametrize("base", [ARCHIVE, None])
def test_first_offsite_attempts_outlive_grace_and_do_not_block_local_creation(
    app: FastAPI, base: str | None
) -> None:
    engine = app.state.db
    configure_s3(engine)
    current = backups.now()
    with Session(engine) as db, write_transaction(db):
        db.add(AccountBackupSchedule(account_id=2, frequency="disabled", keep=1))
        add_offsite_archive(db, 2, ARCHIVE, status="uploaded")
        add_offsite_archive(db, 2, CHILD, base=base)
        add_offsite_archive(db, 2, REPLACEMENT)

    assert backups._maintenance(engine, current + timedelta(days=2), False) == []
    browser = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    response = browser.post("/api/client/backups/2")
    assert response.status_code == 202, response.text


def test_first_offsite_attempts_above_agent_limit_do_not_trigger_retention_conflict(
    app: FastAPI,
) -> None:
    engine = app.state.db
    configure_s3(engine)
    mib = 1024**2
    with Session(engine) as db, write_transaction(db):
        for archive_id in (ARCHIVE, CHILD, REPLACEMENT):
            archive = add_offsite_archive(db, 2, archive_id, size=mib)
            db.get_one(Job, archive.job_id).params = {"storage_limit": 2 * mib}

    assert backups._maintenance(engine, backups.now() + timedelta(days=2), False) == []
    browser = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    response = browser.post("/api/client/backups/2")
    assert response.status_code == 202, response.text


def test_explicit_plan_byte_cap_prunes_local_copies_and_audits_lost_first_attempt(
    app: FastAPI,
) -> None:
    engine = app.state.db
    configure_s3(engine)
    mib = 1024**2
    with Session(engine) as db, write_transaction(db):
        account = db.get_one(Account, 1)
        db.get_one(User, account.owner_user_id).email_verified_at = backups.now()
        limit = (
            backups.retention_budget(account, db.get_one(Plan, account.plan_id)) // mib
        )
        assert limit == 512
        add_offsite_archive(db, 1, ARCHIVE, size=2 * mib, status="uploaded")
        queued = add_offsite_archive(db, 1, CHILD, size=mib)
        add_offsite_archive(db, 1, REPLACEMENT, size=(limit - 1) * mib)
        job_id = queued.job_id

    current = backups.now()
    assert backups._maintenance(engine, current, False) == [(1, ARCHIVE)]
    backups._finish_prune(engine, ARCHIVE)
    with Session(engine) as db, write_transaction(db):
        account = db.get_one(Account, 1)
        db.get_one(Plan, account.plan_id).disk_mb -= 1

    assert backups._maintenance(engine, current, False) == [(1, CHILD)]
    backups._finish_prune(engine, CHILD)
    with Session(engine) as db:
        assert db.get_one(AccountBackup, REPLACEMENT).remote_status == "pending"
        assert db.get_one(Job, job_id).result == {
            "remote_status": "failed",
            "remote_error": "local_retention",
        }
        missed = db.scalars(
            select(AuditLog).where(AuditLog.action == "backup.remote.missed")
        ).one()
        assert missed.target == "account:1"
        assert missed.details == {
            "archive": CHILD,
            "reason": "local_retention",
            "attempted": False,
        }
        alerts = db.scalars(select(NotificationDelivery)).all()
        assert {alert.user_id for alert in alerts} == {1, 3}
        assert all(
            alert.kind == "backup_failed" and alert.event_key == CHILD
            for alert in alerts
        )
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    response = admin.get("/api/admin/audit-log")
    assert response.status_code == 200, response.text
    assert "backup.remote.missed" in response.text


def test_cancellation_after_claim_commit_releases_first_attempt(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = app.state.db
    configure_s3(engine)
    with Session(engine) as db, write_transaction(db):
        add_offsite_archive(db, 1, ARCHIVE)
    target = backups._read_remote_config(engine, "test-secret")
    claim = backups._claim_upload

    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        committed = asyncio.Event()
        return_claim = Event()

        def claim_then_wait(*args: object) -> bool:
            claimed = claim(*args)
            loop.call_soon_threadsafe(committed.set)
            assert return_claim.wait(timeout=5)
            return claimed

        monkeypatch.setattr(backups, "_claim_upload", claim_then_wait)
        attempt = asyncio.create_task(
            backups._attempt_upload(engine, target, None, (1, ARCHIVE, len(SOURCE)))
        )
        try:
            await asyncio.wait_for(committed.wait(), timeout=3)
            assert backups._next_upload(engine) is None
        finally:
            attempt.cancel()
            await asyncio.sleep(0)
            return_claim.set()
            with pytest.raises(asyncio.CancelledError):
                await attempt

    asyncio.run(scenario())
    assert backups._next_upload(engine) == (1, ARCHIVE, len(SOURCE))
    with Session(engine) as db:
        assert not db.get_one(AccountBackup, ARCHIVE).remote_attempted


def test_remote_worker_recovers_previous_claim_before_dispatch(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = app.state.db
    configure_s3(engine)
    with Session(engine) as db, write_transaction(db):
        queued = add_offsite_archive(db, 1, ARCHIVE)
        queued.remote_upload_until = backups.now() + timedelta(hours=3)

    assert backups._next_upload(engine) is None
    monkeypatch.setattr(backups, "REMOTE_POLL_INTERVAL", 0.01)

    async def scenario() -> None:
        uploading = asyncio.Event()

        async def upload(*args: object) -> None:
            uploading.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(backups, "_upload", upload)
        path = db_path(app.state.settings.db_url)
        worker = asyncio.create_task(backups.run_remote(engine, path, "test-secret"))
        standby = None
        try:
            await asyncio.wait_for(uploading.wait(), timeout=3)
            uploading.clear()
            standby = asyncio.create_task(
                backups.run_remote(engine, path, "test-secret")
            )
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(uploading.wait(), timeout=0.1)
            assert backups._next_upload(engine) is None
        finally:
            worker.cancel()
            if standby is not None:
                standby.cancel()
                await asyncio.gather(standby, return_exceptions=True)
            await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "payload", [ftp_payload("ftp"), ftp_payload("ftps"), DRIVE_PAYLOAD]
)
def test_new_target_secrets_are_encrypted_and_redacted(
    app: FastAPI, payload: dict[str, str]
) -> None:
    url = "/api/admin/backups/target"
    admin_origin = "https://admin.example.test"
    admin_headers = headers("admin")
    browser = TestClient(app, base_url=admin_origin, headers=admin_headers)
    secrets = {
        key: value
        for key, value in payload.items()
        if key in {"password", "client_secret", "refresh_token"}
    }
    assert (
        TestClient(app, base_url=ORIGIN, headers=admin_headers)
        .put(url, json=payload)
        .status_code
        == 403
    )
    assert (
        TestClient(
            app, base_url=admin_origin, headers={"Cookie": admin_headers["Cookie"]}
        )
        .put(url, json=payload)
        .status_code
        == 403
    )
    invalid = {
        **payload,
        **(
            {"folder_id": "https://invalid.example/"}
            if payload["kind"] == "drive"
            else {"password": PASSWORD + "\r\nQUIT"}
        ),
    }
    rejected = browser.put(url, json=invalid)
    assert rejected.status_code == 422
    assert all(value not in rejected.text for value in secrets.values())
    reply = browser.put(url, json=payload)
    assert reply.status_code == 200, reply.text
    assert browser.get(url).json() == reply.json()
    assert not secrets.keys() & reply.json().keys()
    with Session(app.state.db) as db:
        stored = db.get(Setting, backup_targets.TARGET_SETTING)
        assert stored is not None and isinstance(stored.value, str)
        assert all(value not in stored.value for value in secrets.values())
        remote = backups.remote_config(db, "test-secret")
        assert remote is not None
        assert remote.config == backup_targets.target_config.validate_python(payload)
        audit = db.scalar(select(AuditLog).where(AuditLog.action == "backup.remote"))
        assert audit is not None and audit.details == {"kind": payload["kind"]}


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, DRIVE_PAYLOAD["client_secret"]),
        ({"client_secret": None}, None),
        ({"client_secret": "replacement-secret"}, "replacement-secret"),
        ({"client_id": "other.apps.googleusercontent.com"}, None),
    ],
)
def test_drive_secret_is_carried_forward_only_for_the_same_oauth_client(
    app: FastAPI, changes: dict[str, str | None], expected: str | None
) -> None:
    browser = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    url = "/api/admin/backups/target"
    assert browser.put(url, json=DRIVE_PAYLOAD).status_code == 200
    replacement = {
        key: value for key, value in DRIVE_PAYLOAD.items() if key != "client_secret"
    }
    reply = browser.put(
        url, json={**replacement, "refresh_token": "replacement-token", **changes}
    )
    assert reply.status_code == 200, reply.text
    assert "client_secret" not in reply.json()
    with Session(app.state.db) as db:
        remote = backups.remote_config(db, "test-secret")
        assert remote is not None and isinstance(
            remote.config, backup_targets.DriveConfig
        )
        secret = remote.config.client_secret
        assert (secret.get_secret_value() if secret is not None else None) == expected


@pytest.mark.parametrize("kind", ["ftp", "ftps"])
def test_ftp_worker_allows_time_for_maximum_size_upload_and_readback(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str
) -> None:
    engine = app.state.db
    config = backup_targets.FtpConfig.model_validate(ftp_payload(kind))
    with Session(engine) as db:
        backups.set_remote(db, config, "test-secret", 3, "127.0.0.1")
        target = backups.remote_config(db, "test-secret")
    assert target is not None
    maximum = 10 * 1024**3
    durations = [2 * 1024**2 * 8 / 100_000_000, 2 * maximum * 8 / 100_000_000]
    deadlines: list[float] = []

    async def spawn(*args: str, **kwargs: object) -> asyncio.subprocess.Process:
        return await create_subprocess(
            sys.executable, "-c", "import sys; sys.stdin.buffer.read()", **kwargs
        )

    async def wait_for[T](awaitable: Awaitable[T], timeout: float) -> T:
        deadlines.append(timeout)
        result = await awaitable
        # Simulate upload and complete readback over a 100 Mb/s link without
        # allocating a 10 GiB fixture or waiting for the modeled elapsed time.
        if timeout <= durations[len(deadlines) - 1]:
            raise TimeoutError
        return result

    create_subprocess = asyncio.create_subprocess_exec
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(asyncio, "wait_for", wait_for)
    with (tmp_path / "archive").open("w+b") as source:
        for size in (1024**2, maximum):
            asyncio.run(
                backups._remote_process(
                    engine, target, "verify-existing", NAME, source=source, size=size
                )
            )
    assert deadlines[0] < deadlines[1] < 2 * 60 * 60


@pytest.mark.parametrize("kind", ["ftp", "ftps"])
def test_ftp_backup_verifies_before_rename_and_retries_staging(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    entries = {"unrelated.txt": b"keep"}
    calls: list[str] = []
    corrupt = True

    class FakeFtp:
        def __init__(self, *, timeout: int) -> None:
            assert timeout == 30

        def connect(self, host: str, port: int) -> None:
            assert (host, port) == ("backup.example.test", 21)
            calls.append("connect")

        def login(self, user: str, password: str) -> None:
            assert (user, password) == ("backups", PASSWORD)
            calls.append("login")

        def cwd(self, path: str) -> None:
            assert path == "/archives"
            calls.append("cwd")

        def retrlines(self, command: str, report: Callable[[str], None]) -> None:
            assert command == "MLSD"
            for name in entries:
                report(f"type=file; {name}")

        def storbinary(self, command: str, source: BinaryIO, *, blocksize: int) -> None:
            assert command == f"STOR {PART}"
            data = source.read()
            entries[PART] = data[::-1] if corrupt else data
            calls.append("store")

        def retrbinary(
            self, command: str, report: Callable[[bytes], None], *, blocksize: int
        ) -> None:
            method, name = command.split()
            assert method == "RETR"
            report(entries[name][:2])
            report(entries[name][2:])
            calls.append("verify")

        def rename(self, old: str, new: str) -> None:
            assert (old, new) == (PART, NAME)
            entries[new] = entries.pop(old)
            calls.append("rename")

        def delete(self, name: str) -> None:
            del entries[name]

        def close(self) -> None:
            calls.append("close")

    class FakeFtps(FakeFtp):
        def __init__(self, *, context: ssl.SSLContext, timeout: int) -> None:
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            super().__init__(timeout=timeout)

        def prot_p(self) -> None:
            calls.append("protect-data")

        def auth(self) -> None:
            calls.append("tls")

    monkeypatch.setattr(backup_targets.ftplib, "FTP", FakeFtp)
    monkeypatch.setattr(backup_targets, "FtpsClient", FakeFtps)
    config = backup_targets.FtpConfig.model_validate(ftp_payload(kind))
    target = backup_targets.FtpTarget(config)
    with pytest.raises(OSError):
        target.upload(BytesIO(SOURCE), NAME, len(SOURCE))
    assert NAME not in entries and PART in entries
    assert calls[: calls.index("cwd")] == (
        ["connect", "tls", "login", "protect-data"]
        if kind == "ftps"
        else ["connect", "login"]
    )
    corrupt = False
    target.upload(BytesIO(SOURCE), NAME, len(SOURCE))
    assert entries[NAME] == SOURCE and PART not in entries
    target.upload(BytesIO(SOURCE), NAME, len(SOURCE))
    assert calls.count("store") == 2 and calls.count("rename") == 1
    entries[PART] = b"orphan from an interrupted transfer"
    target.delete(NAME)
    target.delete(NAME)
    assert entries == {"unrelated.txt": b"keep"}


def test_ftps_does_not_fall_back_or_expose_server_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts = []

    class FailingFtps:
        def __init__(self, **kwargs: object) -> None:
            attempts.append("tls")

        def connect(self, host: str, port: int) -> None:
            pass

        def auth(self) -> None:
            raise ssl.SSLError(f"unsolicited response with {PASSWORD}")

        def login(self, user: str, password: str) -> None:
            pytest.fail("FTPS sent credentials before completing TLS")

        def close(self) -> None:
            attempts.append("closed")

    def plaintext(**kwargs: object) -> None:
        pytest.fail("FTPS attempted plaintext fallback")

    monkeypatch.setattr(backup_targets, "FtpsClient", FailingFtps)
    monkeypatch.setattr(backup_targets.ftplib, "FTP", plaintext)
    target = backup_targets.FtpTarget(
        backup_targets.FtpConfig.model_validate(ftp_payload("ftps"))
    )
    with pytest.raises(OSError) as rejected:
        target.upload(BytesIO(SOURCE), NAME, len(SOURCE))
    assert PASSWORD not in str(rejected.value)
    assert attempts == ["tls", "closed"]


def test_ftps_offers_control_session_on_data_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = Mock(spec=ssl.SSLContext)
    client = backup_targets.FtpsClient(context=context, timeout=30)
    client.host = "backup.example.test"
    client.sock = Mock(spec=ssl.SSLSocket)
    client.sock.session = Mock(spec=ssl.SSLSession)
    data = Mock(spec=socket)
    transfer = Mock(return_value=(data, 8))
    monkeypatch.setattr(backup_targets.ftplib.FTP, "ntransfercmd", transfer)
    assert client.ntransfercmd("RETR archive") == (context.wrap_socket.return_value, 8)
    transfer.assert_called_once_with(client, "RETR archive", None)
    context.wrap_socket.assert_called_once_with(
        data, server_hostname=client.host, session=client.sock.session
    )
    context.wrap_socket.side_effect = ssl.SSLError("handshake failed")
    with pytest.raises(ssl.SSLError):
        client.ntransfercmd("RETR archive")
    data.close.assert_called_once()


def test_drive_oauth_verified_upload_and_delete_with_fake_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_id = "drive-file-id"
    metadata: dict[str, object] | None = None
    writes = 0
    expected_form = {
        "grant_type": ["refresh_token"],
        "client_id": [DRIVE_PAYLOAD["client_id"]],
        "client_secret": [DRIVE_PAYLOAD["client_secret"]],
        "refresh_token": [DRIVE_PAYLOAD["refresh_token"]],
    }
    upload_url = "https://www.googleapis.com/upload/drive/v3/files?upload_id=opaque"

    def request(
        host: str,
        method: str,
        path: str,
        body: bytes | BinaryIO | None = None,
        *,
        headers: dict[str, str],
    ) -> tuple[int, str | None, bytes]:
        nonlocal metadata, writes
        if host == "oauth2.googleapis.com":
            assert method == "POST" and path == "/token"
            assert isinstance(body, bytes) and parse_qs(body.decode()) == expected_form
            return 200, None, b'{"access_token":"fake-access-token"}'
        assert (
            host == "www.googleapis.com"
            and headers["Authorization"] == "Bearer fake-access-token"
        )
        if path == "/drive/v3/files/generateIds?count=1&space=drive":
            return 200, None, json.dumps({"ids": [file_id]}).encode()
        if method == "POST":
            assert path == "/upload/drive/v3/files?uploadType=resumable" and isinstance(
                body, bytes
            )
            assert json.loads(body) == {
                "id": file_id,
                "name": NAME,
                "parents": [DRIVE_PAYLOAD["folder_id"]],
                "appProperties": {"lpanelArchive": NAME},
            }
            return 200, upload_url, b""
        if method == "PUT":
            assert path == "/upload/drive/v3/files?upload_id=opaque"
            assert (
                body is not None
                and not isinstance(body, bytes)
                and body.read() == SOURCE
            )
            assert headers["Content-Length"] == str(len(SOURCE))
            writes += 1
            metadata = {
                "name": NAME,
                "parents": [DRIVE_PAYLOAD["folder_id"]],
                "trashed": False,
                "size": str(len(SOURCE)),
                "sha256Checksum": hashlib.sha256(SOURCE).hexdigest(),
                "appProperties": {"lpanelArchive": NAME},
            }
            raise OSError("Response lost after publication")
        if method == "DELETE":
            assert path == f"/drive/v3/files/{file_id}"
            metadata = None
            return 204, None, b""
        assert method == "GET" and path.startswith(f"/drive/v3/files/{file_id}?fields=")
        return (
            (404, None, b"")
            if metadata is None
            else (200, None, json.dumps(metadata).encode())
        )

    monkeypatch.setattr(backup_targets.DriveTarget, "_request", staticmethod(request))
    config = backup_targets.DriveConfig.model_validate(DRIVE_PAYLOAD)
    assert backup_targets.DriveTarget(config).allocate() == file_id
    target = backup_targets.DriveTarget(config, file_id)
    with pytest.raises(OSError):
        target.upload(BytesIO(SOURCE), NAME, len(SOURCE))
    target = backup_targets.DriveTarget(config, file_id)
    target.upload(BytesIO(SOURCE), NAME, len(SOURCE))
    assert writes == 1 and metadata is not None
    assert metadata["sha256Checksum"] == hashlib.sha256(SOURCE).hexdigest()
    metadata["sha256Checksum"] = "bad-checksum"
    with pytest.raises(OSError, match="contents differ"):
        target.upload(BytesIO(SOURCE), NAME, len(SOURCE))
    metadata["parents"] = ["unrelated-folder"]
    with pytest.raises(OSError, match="identity"):
        target.delete(NAME)
    metadata["parents"] = [DRIVE_PAYLOAD["folder_id"]]
    target.delete(NAME)
    target.delete(NAME)
    assert metadata is None


def test_drive_rejects_upload_redirect_and_redacts_oauth_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def request(
        host: str, method: str, *args: object, **kwargs: object
    ) -> tuple[int, str | None, bytes]:
        if host == "oauth2.googleapis.com":
            return 200, None, b'{"access_token":"fake-access-token"}'
        assert host == "www.googleapis.com" and method != "PUT"
        if method == "GET":
            return 404, None, b""
        return (
            200,
            "https://untrusted.example/upload/drive/v3/files?upload_id=opaque",
            b"",
        )

    config = backup_targets.DriveConfig.model_validate(DRIVE_PAYLOAD)
    monkeypatch.setattr(backup_targets.DriveTarget, "_request", staticmethod(request))
    with pytest.raises(OSError, match="Could not start"):
        backup_targets.DriveTarget(config, "file-id").upload(
            BytesIO(SOURCE), NAME, len(SOURCE)
        )

    def oauth_error(*args: object, **kwargs: object) -> tuple[int, str | None, bytes]:
        return 400, None, json.dumps(DRIVE_PAYLOAD).encode()

    monkeypatch.setattr(
        backup_targets.DriveTarget, "_request", staticmethod(oauth_error)
    )
    with pytest.raises(OSError) as rejected:
        backup_targets.DriveTarget(config).allocate()
    assert DRIVE_PAYLOAD["refresh_token"] not in str(rejected.value)
    assert DRIVE_PAYLOAD["client_secret"] not in str(rejected.value)


def test_remote_worker_retries_persisted_drive_id_and_prunes_in_chain_order(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    engine = app.state.db
    config = backup_targets.DriveConfig.model_validate(DRIVE_PAYLOAD)
    destination = backup_targets.destination(config)
    with Session(engine) as db:
        backups.set_remote(db, config, "test-secret", 3, "127.0.0.1")
    with Session(engine) as db, db.begin():
        for archive_id, base in [
            (ARCHIVE, None),
            (CHILD, ARCHIVE),
            (REPLACEMENT, None),
        ]:
            job = Job(
                kind=backups.KIND, status="ok", account_id=1, params={}, result={}
            )
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive_id,
                    account_id=1,
                    job_id=job.id,
                    size_bytes=len(SOURCE),
                    base_archive=base,
                    databases=[],
                    remote_status="disabled"
                    if archive_id == REPLACEMENT
                    else "pending",
                )
            )
            path = tmp_path / backups.filename(1, archive_id)
            path.write_bytes(SOURCE)
            path.chmod(0o640)

    monkeypatch.setattr(backups, "STORAGE_DIR", tmp_path)
    monkeypatch.setattr(backups, "REMOTE_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(backups, "REMOTE_UPLOAD_RETRIES", (0, 0))
    uploads: list[str] = []
    deletions: list[str] = []
    allocated: list[str] = []

    async def process(
        worker_engine: Engine,
        selected: backups.RemoteConfiguration,
        operation: str,
        name: str = "",
        *,
        source: BinaryIO | None = None,
        size: int = 0,
        file_id: str | None = None,
    ) -> bytes:
        assert worker_engine is engine and selected.config == config
        if operation == "allocate":
            allocated.append(f"file-{len(allocated)}")
            return allocated[-1].encode()
        archive_id = name.removeprefix("1-").removesuffix(".tar.gz")
        with Session(engine) as db:
            copy = db.get_one(RemoteBackupCopy, (destination, archive_id))
            assert copy.file_id == file_id
        if operation == "delete":
            deletions.append(archive_id)
            if len(deletions) == 1:
                raise OSError("transient deletion failure")
        else:
            assert (
                operation == "verify-existing"
                and source is not None
                and source.read() == SOURCE
            )
            assert size == len(SOURCE) and file_id is not None
            uploads.append(file_id)
            if len(uploads) == 1:
                raise OSError("transient upload failure")
        return b""

    monkeypatch.setattr(backups, "_remote_process", process)

    async def wait_for(predicate: Callable[[], bool]) -> None:
        worker = asyncio.create_task(
            backups.run_remote(
                engine, db_path(app.state.settings.db_url), "test-secret"
            )
        )
        try:
            async with asyncio.timeout(3):
                while not predicate():
                    await asyncio.sleep(0.01)
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    def uploaded(archive_id: str) -> bool:
        with Session(engine) as db:
            return db.get_one(AccountBackup, archive_id).remote_status == "uploaded"

    asyncio.run(wait_for(lambda: uploaded(CHILD)))
    assert uploads == ["file-0", "file-0", "file-0", "file-1"]
    assert allocated == ["file-0", "file-1"]
    with Session(engine) as db, db.begin():
        assert db.get_one(AccountBackup, ARCHIVE).remote_attempts == 1
        db.delete(db.get_one(AccountBackup, ARCHIVE))
        db.delete(db.get_one(AccountBackup, CHILD))
        db.get_one(AccountBackup, REPLACEMENT).remote_status = "pending"
    assert backups._next_remote_prune(engine, destination) is None
    assert backups._next_remote_prune(engine, "replaced-destination") is None

    def replacement_uploaded_and_prune_retry_scheduled() -> bool:
        with Session(engine) as db:
            child = db.get_one(RemoteBackupCopy, (destination, CHILD))
            return (
                db.get_one(AccountBackup, REPLACEMENT).remote_status == "uploaded"
                and child.retry_at is not None
            )

    asyncio.run(wait_for(replacement_uploaded_and_prune_retry_scheduled))
    with Session(engine) as db, db.begin():
        child = db.get_one(RemoteBackupCopy, (destination, CHILD))
        assert child.retry_at is not None
        assert backups._next_remote_prune(engine, destination) is None
        child.retry_at = None

    def chain_pruned() -> bool:
        with Session(engine) as db:
            return db.get(RemoteBackupCopy, (destination, ARCHIVE)) is None

    asyncio.run(wait_for(chain_pruned))
    assert deletions == [CHILD, CHILD, ARCHIVE]
    with Session(engine) as db:
        assert db.get_one(RemoteBackupCopy, (destination, REPLACEMENT)).verified


@pytest.mark.parametrize("operation", ["allocate", "verify-existing", "delete"])
@pytest.mark.parametrize("replace", [False, True])
def test_target_change_blocks_dispatch_before_worker_receives_credentials(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, operation: str, replace: bool
) -> None:
    engine = app.state.db
    config = backup_targets.DriveConfig.model_validate(DRIVE_PAYLOAD)
    with Session(engine) as db:
        backups.set_remote(db, config, "test-secret", 3, "127.0.0.1")
        target = backups.remote_config(db, "test-secret")
        assert target is not None
    destination = backup_targets.destination(config)
    if operation == "delete":
        with Session(engine) as db, db.begin():
            db.add(
                RemoteBackupCopy(
                    destination=destination,
                    archive_id=ARCHIVE,
                    account_id=1,
                    job_id=1,
                    file_id="drive-file-id",
                )
            )

    subprocesses: list[asyncio.subprocess.Process] = []
    create_subprocess = asyncio.create_subprocess_exec

    async def spawn(*args: str, **kwargs: object) -> asyncio.subprocess.Process:
        assert DRIVE_PAYLOAD["refresh_token"] not in args
        # Resaving the same destination also invalidates credentials read before
        # that write. The child must still be waiting for input at this point.
        with Session(engine) as db:
            backups.set_remote(
                db, config if replace else None, "test-secret", 3, "127.0.0.1"
            )
        child = await create_subprocess(
            sys.executable,
            "-c",
            "import sys; sys.stdin.buffer.read(); sys.exit(42)",
            **kwargs,
        )
        subprocesses.append(child)
        assert child.stdin is not None
        monkeypatch.setattr(
            child.stdin,
            "write",
            Mock(side_effect=AssertionError("stale target dispatched")),
        )
        return child

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    with pytest.raises(backups.RemoteTargetChanged):
        if operation == "delete":
            asyncio.run(backups._prune_remote(engine, target, config))
        else:
            asyncio.run(backups._remote_process(engine, target, operation))
    assert len(subprocesses) == 1 and subprocesses[0].returncode == -9
    if operation == "delete":
        with Session(engine) as db:
            assert db.get_one(RemoteBackupCopy, (destination, ARCHIVE)).retry_at is None
            assert (
                db.scalar(
                    select(AuditLog).where(AuditLog.action == "backup.remote.prune")
                )
                is None
            )


@pytest.mark.parametrize("outcome", ["uploaded", "exhausted", "expired", "disabled"])
def test_local_retention_preserves_pending_incremental_and_base_until_retry_resolves(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    engine = app.state.db
    current = backups.now()
    monkeypatch.setattr(backups, "now", lambda: current)
    config = backup_targets.DriveConfig.model_validate(DRIVE_PAYLOAD)
    with Session(engine) as db:
        backups.set_remote(db, config, "test-secret", 3, "127.0.0.1")
        target = backups.remote_config(db, "test-secret")
        assert target is not None
    with Session(engine) as db, db.begin():
        db.add(AccountBackupSchedule(account_id=1, frequency="disabled", keep=1))
        for archive_id, base in [
            (ARCHIVE, None),
            (CHILD, ARCHIVE),
            (REPLACEMENT, None),
        ]:
            job = Job(
                kind=backups.KIND, status="ok", account_id=1, params={}, result={}
            )
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive_id,
                    account_id=1,
                    job_id=job.id,
                    size_bytes=len(SOURCE),
                    base_archive=base,
                    databases=[],
                    remote_status="pending" if archive_id == CHILD else "uploaded",
                )
            )

    assert backups._maintenance(engine, current, False) == []
    backups._finish_upload(engine, target, CHILD, "failed", retry=True)
    assert backups._next_upload(engine) is None
    assert backups._maintenance(engine, current, False) == []
    current += timedelta(seconds=backups.REMOTE_UPLOAD_RETRIES[0])
    assert backups._next_upload(engine) == (1, CHILD, len(SOURCE))
    assert backups._maintenance(engine, current, False) == []

    if outcome == "uploaded":
        backups._finish_upload(engine, target, CHILD, "uploaded")
    elif outcome == "exhausted":
        for delay in backups.REMOTE_UPLOAD_RETRIES[1:]:
            backups._finish_upload(engine, target, CHILD, "failed", retry=True)
            current += timedelta(seconds=delay)
            assert backups._maintenance(engine, current, False) == []
        backups._finish_upload(engine, target, CHILD, "failed", retry=True)
    elif outcome == "expired":
        current += backups.REMOTE_ATTEMPT_WINDOW
    else:
        with Session(engine) as db:
            backups.set_remote(db, None, "test-secret", 3, "127.0.0.1")
    assert backups._maintenance(engine, current, False) == [(1, CHILD)]
    backups._finish_prune(engine, CHILD)
    assert backups._maintenance(engine, current, False) == [(1, ARCHIVE)]


@pytest.mark.parametrize("cancel", [False, True])
def test_local_retention_protects_claimed_incremental_during_full_upload(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, cancel: bool
) -> None:
    engine = app.state.db
    current = backups.now()
    monkeypatch.setattr(backups, "now", lambda: current)
    monkeypatch.setattr(backups, "STORAGE_DIR", tmp_path)
    config = backup_targets.FtpConfig.model_validate(ftp_payload("ftp"))
    with Session(engine) as db:
        backups.set_remote(db, config, "test-secret", 3, "127.0.0.1")
    with Session(engine) as db, db.begin():
        db.add(AccountBackupSchedule(account_id=1, frequency="disabled", keep=1))
        for archive_id, base in [
            (ARCHIVE, None),
            (CHILD, ARCHIVE),
            (REPLACEMENT, None),
        ]:
            job = Job(
                kind=backups.KIND,
                status="ok",
                account_id=1,
                params={},
                result={},
                created_at=current,
            )
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive_id,
                    account_id=1,
                    job_id=job.id,
                    base_archive=base,
                    size_bytes=len(SOURCE),
                    databases=[],
                    remote_status="pending" if archive_id == CHILD else "uploaded",
                )
            )
            path = tmp_path / backups.filename(1, archive_id)
            path.write_bytes(SOURCE)
            path.chmod(0o640)

    async def scenario() -> None:
        nonlocal current
        base_started = asyncio.Event()
        finish_base = asyncio.Event()
        completed: list[str] = []

        async def process(
            worker_engine: Engine,
            target: backups.RemoteConfiguration,
            operation: str,
            name: str,
            *,
            source: BinaryIO,
            size: int,
            file_id: str | None,
        ) -> bytes:
            assert operation == "verify-existing" and source.read() == SOURCE
            if name == NAME:
                base_started.set()
                await finish_base.wait()
            completed.append(name)
            return b""

        monkeypatch.setattr(backups, "_remote_process", process)
        worker = asyncio.create_task(
            backups.run_remote(
                engine, db_path(app.state.settings.db_url), "test-secret"
            )
        )
        try:
            async with asyncio.timeout(3):
                await base_started.wait()
                current += backups.REMOTE_ATTEMPT_WINDOW
                assert backups._maintenance(engine, current, False) == []
                assert backups._next_upload(engine) is None
                if not cancel:
                    finish_base.set()
                    while True:
                        with Session(engine) as db:
                            child = db.get_one(AccountBackup, CHILD)
                            if (
                                child.remote_status == "uploaded"
                                and child.remote_upload_until is None
                            ):
                                break
                        await asyncio.sleep(0.01)
                    assert completed == [NAME, backups.filename(1, CHILD)]
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(scenario())
    if cancel:
        assert backups._next_upload(engine) == (1, CHILD, len(SOURCE))
        assert backups._maintenance(engine, current, False) == []
        return
    assert backups._maintenance(engine, current, False) == [(1, CHILD)]
    backups._finish_prune(engine, CHILD)
    assert backups._maintenance(engine, current, False) == [(1, ARCHIVE)]


@pytest.mark.parametrize(
    ("host", "status", "payload", "denied"),
    [
        ("oauth2.googleapis.com", 400, {"error": "invalid_grant"}, True),
        ("oauth2.googleapis.com", 503, {"error": "temporarily_unavailable"}, False),
        (backup_targets.DRIVE_HOST, 401, {}, True),
        (
            backup_targets.DRIVE_HOST,
            403,
            {"error": {"errors": [{"reason": "insufficientPermissions"}]}},
            True,
        ),
        (
            backup_targets.DRIVE_HOST,
            403,
            {"error": {"errors": [{"reason": "rateLimitExceeded"}]}},
            False,
        ),
    ],
)
def test_drive_authorization_errors_are_distinct_and_redacted(
    monkeypatch: pytest.MonkeyPatch,
    host: str,
    status: int,
    payload: dict[str, object],
    denied: bool,
) -> None:
    response = MagicMock(status=status)
    response.__enter__.return_value = response
    response.read.return_value = json.dumps(
        {
            **payload,
            "error_description": DRIVE_PAYLOAD["refresh_token"],
        }
    ).encode()
    connection = Mock()
    connection.getresponse.return_value = response
    monkeypatch.setattr(
        backup_targets, "HTTPSConnection", Mock(return_value=connection)
    )
    if denied:
        with pytest.raises(backup_targets.DriveAuthorizationError) as error:
            backup_targets.DriveTarget._request(host, "POST", "/token", headers={})
        assert DRIVE_PAYLOAD["refresh_token"] not in str(error.value)
    else:
        result, _, _ = backup_targets.DriveTarget._request(
            host, "POST", "/token", headers={}
        )
        assert result == status


def test_drive_reauthorization_requeues_an_exhausted_backup(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    engine = app.state.db
    monkeypatch.setattr(backups, "STORAGE_DIR", tmp_path)
    monkeypatch.setattr(backups, "REMOTE_POLL_INTERVAL", 0.01)
    monkeypatch.setattr(backups, "REMOTE_UPLOAD_RETRIES", (0, 0))
    browser = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    url = "/api/admin/backups/target"
    reply = browser.put(url, json=DRIVE_PAYLOAD)
    assert reply.status_code == 200 and reply.json()["authorization_failed"] is False
    with Session(engine) as db, db.begin():
        for archive_id, status, removing in [
            (ARCHIVE, "pending", False),
            (CHILD, "failed", True),
            (REPLACEMENT, "uploaded", False),
        ]:
            job = Job(
                kind=backups.KIND,
                status="ok",
                account_id=1,
                params={},
                result={"remote_status": status},
            )
            db.add(job)
            db.flush()
            db.add(
                AccountBackup(
                    id=archive_id,
                    account_id=1,
                    job_id=job.id,
                    size_bytes=len(SOURCE),
                    databases=[],
                    remote_status=status,
                    removing=removing,
                )
            )
    path = tmp_path / NAME
    path.write_bytes(SOURCE)
    path.chmod(0o640)

    create_subprocess = asyncio.create_subprocess_exec

    async def spawn(*args: str, **kwargs: object) -> asyncio.subprocess.Process:
        assert args[6] in {"allocate", "verify-existing"}
        script = (
            "import json, sys\n"
            "config = json.load(sys.stdin)\n"
            "assert config['kind'] == 'drive' and config['client_secret']\n"
            "if not config['refresh_token'].startswith('new-'):\n"
            f"    sys.exit({backup_targets.DRIVE_AUTHORIZATION_EXIT})\n"
            "if sys.argv[1] == 'allocate':\n"
            "    print('drive-file-id')\n"
        )
        return await create_subprocess(sys.executable, "-c", script, args[6], **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)

    async def run_until(status: str) -> None:
        worker = asyncio.create_task(
            backups.run_remote(
                engine, db_path(app.state.settings.db_url), "test-secret"
            )
        )
        try:
            async with asyncio.timeout(3):
                while True:
                    with Session(engine) as db:
                        archive = db.get_one(AccountBackup, ARCHIVE)
                        if (
                            archive.remote_status == status
                            and archive.remote_upload_until is None
                        ):
                            return
                    await asyncio.sleep(0.01)
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)

    asyncio.run(run_until("failed"))
    failed = browser.get(url)
    assert failed.json() == {**reply.json(), "authorization_failed": True}
    assert DRIVE_PAYLOAD["refresh_token"] not in failed.text
    assert DRIVE_PAYLOAD["client_secret"] not in failed.text
    with Session(engine) as db:
        archive = db.get_one(AccountBackup, ARCHIVE)
        assert archive.remote_attempts == len(backups.REMOTE_UPLOAD_RETRIES)
    replacement = {
        key: value for key, value in DRIVE_PAYLOAD.items() if key != "client_secret"
    }
    assert (
        browser.put(url, json={**replacement, "refresh_token": "new-token"}).status_code
        == 200
    )
    assert browser.get(url).json() == reply.json()
    with Session(engine) as db:
        archive = db.get_one(AccountBackup, ARCHIVE)
        assert archive.remote_status == "pending" and archive.remote_attempts == 0
        assert db.get_one(Job, archive.job_id).result == {"remote_status": "pending"}
        assert db.get_one(AccountBackup, CHILD).remote_status == "failed"
        assert db.get_one(AccountBackup, REPLACEMENT).remote_status == "uploaded"
    asyncio.run(run_until("uploaded"))
    destination = backup_targets.destination(
        backup_targets.DriveConfig.model_validate(DRIVE_PAYLOAD)
    )
    with Session(engine) as db:
        assert db.get_one(RemoteBackupCopy, (destination, ARCHIVE)).verified
