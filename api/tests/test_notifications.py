import asyncio
import hmac
import json
import socket
import ssl
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as client_app

from lpanel.agent import AgentClient
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    AuditLog,
    Certificate,
    Job,
    MonitorTarget,
    NotificationDelivery,
    NotificationPreference,
    Plan,
    Site,
    User,
)
from lpanel.services import auth, hosting_quota, jobs, mailer, system
from lpanel.services import notification_channels as transport
from lpanel.services import notification_worker as worker
from lpanel.services import notifications as bus
from lpanel.services import ssl as certificates
from lpanel.services.monitoring import uptime
from lpanel.services.monitoring.probes import Outcome
from lpanel.services.public_network import PublicResolver

app = client_app

ADMIN = "https://admin.example.test"
CLIENT_ROUTE = "/api/client/notifications"
ADMIN_ROUTE = "/api/admin/notifications"
TOKEN = "123456:telegram-test-token_example"
SECRET = "a notification signing secret"
WEBHOOK = "https://hooks.example.test/events?instance=primary"


def test_preferences_scope_validation_and_log(app: FastAPI) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    bob = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    assert alice.get(ADMIN_ROUTE).status_code == 403
    assert (
        admin.get(ADMIN_ROUTE, headers={"Host": "panel.example.test"}).status_code
        == 403
    )
    assert admin.get(CLIENT_ROUTE).status_code == 403
    assert alice.get(CLIENT_ROUTE).headers["cache-control"] == "no-store"
    assert (
        alice.put(
            CLIENT_ROUTE,
            headers={"X-CSRF-Token": "wrong"},
            json={"email": False, "events": {}},
        ).status_code
        == 403
    )
    assert (
        alice.put(
            CLIENT_ROUTE, json={"email": None, "events": {"service_down": True}}
        ).status_code
        == 422
    )
    changes = {
        "email": False,
        "events": {"backup_failed": True},
        "telegram": {"token": TOKEN, "chat_id": "-123"},
        "webhook": {"url": WEBHOOK, "secret": SECRET},
    }
    response = alice.put(CLIENT_ROUTE, json=changes)
    assert response.status_code == 200, response.text
    assert response.json()["telegram_configured"]
    assert response.json()["webhook_configured"]
    assert response.json()["email"] is False
    assert not bob.get(CLIENT_ROUTE).json()["webhook_configured"]
    for secret in TOKEN, SECRET, WEBHOOK:
        assert secret not in response.text
    invalid = {
        **changes,
        "telegram": {"token": "super-secret-test-value", "chat_id": "23"},
    }
    response = alice.put(CLIENT_ROUTE, json=invalid)
    assert response.status_code == 422
    assert "super-secret-test-value" not in response.text

    response = admin.put(
        f"{ADMIN_ROUTE}/defaults",
        json={
            "email": True,
            "events": {"backup_failed": False},
        },
    )
    assert response.status_code == 200, response.text
    with Session(app.state.db) as db, write_transaction(db):
        alice_config = db.get_one(NotificationPreference, 1)
        assert TOKEN not in alice_config.telegram
        assert SECRET not in alice_config.webhook
        assert WEBHOOK not in alice_config.webhook
        assert db.get(NotificationPreference, 2) is None
        bus.publish(
            db,
            bus.EventKind.BACKUP_FAILED,
            "account:1",
            "1",
            "Alice backup failed.",
            account=db.get_one(Account, 1),
        )
        bus.publish(
            db,
            bus.EventKind.BACKUP_FAILED,
            "account:2",
            "2",
            "Bob backup failed.",
            account=db.get_one(Account, 2),
        )
        for entry in db.scalars(
            select(AuditLog).where(AuditLog.action.like("notifications.%"))
        ):
            assert TOKEN not in str(entry.details)
            assert SECRET not in str(entry.details)

    log = alice.get(f"{CLIENT_ROUTE}/deliveries").json()["items"]
    assert {item["channel"] for item in log} == {"telegram", "webhook"}
    assert {item["message"] for item in log} == {"Alice backup failed."}
    assert {item["status"] for item in log} == {"queued"}
    assert not bob.get(f"{CLIENT_ROUTE}/deliveries").json()["items"]
    assert not admin.get(f"{ADMIN_ROUTE}/deliveries").json()["items"]

    response = alice.put(
        CLIENT_ROUTE, json={"email": False, "events": {}, "webhook": None}
    )
    assert response.status_code == 200
    assert not response.json()["webhook_configured"]
    assert response.json()["telegram_configured"]
    # Disabled channels and events are rechecked when the worker claims a row.
    assert worker.claim(app.state.db, app.state.settings) == []
    assert {
        item["status"]
        for item in alice.get(f"{CLIENT_ROUTE}/deliveries").json()["items"]
    } == {"cancelled"}


def test_replacement_cancels_webhook_retries_and_preserves_other_channels(
    app: FastAPI,
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    engine = app.state.db
    settings = app.state.settings
    prefs = {
        "email": False,
        "events": {},
        "telegram": {"token": TOKEN, "chat_id": "-123"},
        "webhook": {"url": WEBHOOK, "secret": SECRET},
    }
    assert alice.put(CLIENT_ROUTE, json=prefs).status_code == 200
    with Session(engine) as db, write_transaction(db):
        user = db.get_one(User, 1)
        bus.publish(
            db,
            bus.EventKind.BACKUP_FAILED,
            "account:1",
            "old",
            "Backup failed.",
            user=user,
        )
    telegram, webhook = worker.claim(engine, settings)
    worker.finish(engine, telegram, None)
    worker.finish(engine, webhook, transport.DeliveryError("Temporary failure."))

    response = alice.put(
        CLIENT_ROUTE,
        json={
            "email": False,
            "events": {},
            "webhook": {"url": "https://other.example.test/", "secret": SECRET},
        },
    )
    assert response.status_code == 200
    with Session(engine) as db:
        rows = {row.channel: row for row in db.scalars(select(NotificationDelivery))}
        assert rows["telegram"].status == "sent"
        assert rows["webhook"].status == "cancelled"
        assert rows["webhook"].due_at is None
        assert rows["webhook"].last_error == (
            "The channel credentials changed. Temporary failure."
        )
    with Session(engine) as db, write_transaction(db):
        user = db.get_one(User, 1)
        bus.publish(
            db,
            bus.EventKind.BACKUP_FAILED,
            "account:1:remote",
            "new",
            "Another backup failed.",
            user=user,
        )
    assert [attempt.channel for attempt in worker.claim(engine, settings)] == [
        "telegram",
        "webhook",
    ]


@pytest.mark.parametrize("dispatch_first", [False, True])
def test_webhook_rotation_coordinates_with_dispatch(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, dispatch_first: bool
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    engine = app.state.db
    settings = app.state.settings
    current = bus.now()
    monkeypatch.setattr(bus, "now", lambda: current)

    def save_webhook(url: str) -> int:
        return alice.put(
            CLIENT_ROUTE,
            json={
                "email": False,
                "events": {},
                "webhook": {"url": url, "secret": SECRET},
            },
        ).status_code

    replacement = "https://other.example.test/"
    assert save_webhook(WEBHOOK) == 200
    with Session(engine) as db, write_transaction(db):
        bus.publish(
            db,
            bus.EventKind.BACKUP_FAILED,
            "backup:1",
            "old",
            "Backup failed.",
            user=db.get_one(User, 1),
        )
    [attempt] = worker.claim(engine, settings)

    async def post(
        endpoint: transport.Endpoint, *_args: object, **_kwargs: object
    ) -> None:
        nonlocal current
        assert endpoint == transport.webhook_endpoint(WEBHOOK)
        assert await asyncio.to_thread(save_webhook, replacement) == 409
        current += worker.LEASE + timedelta(seconds=1)
        assert await asyncio.to_thread(worker.claim, engine, settings) == []

    send = AsyncMock(side_effect=post)
    monkeypatch.setattr(transport, "post", send)

    async def dispatch() -> None:
        resolver = PublicResolver(1)
        try:
            await worker._perform(
                engine, settings, attempt, resolver, ssl.create_default_context()
            )
        finally:
            resolver.close()

    if dispatch_first:
        asyncio.run(dispatch())
        send.assert_awaited_once()
        assert save_webhook(replacement) == 200
    else:
        assert save_webhook(replacement) == 200
        asyncio.run(dispatch())
        send.assert_not_awaited()

    with Session(engine) as db:
        row = db.get_one(NotificationDelivery, attempt.id)
        assert row.status == ("sent" if dispatch_first else "cancelled")
        assert row.last_error == (
            None if dispatch_first else "The channel credentials changed."
        )
        assert row.finished_at is not None and row.due_at is None


def test_event_dedup_throttle_and_retry(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    moment = bus.now()
    current = moment
    monkeypatch.setattr(bus, "now", lambda: current)
    with Session(app.state.db) as db, write_transaction(db):
        bus.publish(db, bus.EventKind.SERVICE_DOWN, "nginx", "first", "nginx is down.")
        bus.publish(db, bus.EventKind.SERVICE_DOWN, "nginx", "second", "nginx is down.")
    current += bus.COOLDOWN + timedelta(seconds=1)
    with Session(app.state.db) as db, write_transaction(db):
        bus.publish(db, bus.EventKind.SERVICE_DOWN, "nginx", "first", "Duplicate.")
    [attempt] = worker.claim(app.state.db, app.state.settings)
    assert attempt.user_id == 3 and attempt.channel == "email"
    assert worker.claim(app.state.db, app.state.settings) == []
    worker.finish(app.state.db, attempt, transport.DeliveryError("Temporary failure."))
    assert worker.claim(app.state.db, app.state.settings) == []
    current += timedelta(seconds=worker.RETRIES[0])
    [retry] = worker.claim(app.state.db, app.state.settings)
    assert retry.id == attempt.id and retry.number == 2
    worker.finish(
        app.state.db, attempt, None
    )  # Stale completion cannot consume the lease.
    worker.finish(app.state.db, retry, None)
    with Session(app.state.db) as db:
        [row] = db.scalars(select(NotificationDelivery)).all()
        assert row.status == "sent" and row.attempts == 2 and row.last_error is None


def test_service_alert_is_queued_when_tenant_deliveries_are_full(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bus, "MAX_PENDING_PER_CHANNEL", 2)
    monkeypatch.setattr(bus, "MAX_PENDING_PANEL_PER_CHANNEL", 1)
    monkeypatch.setattr(worker, "SLOTS", 2)
    with Session(app.state.db) as db, write_transaction(db):
        account = db.get_one(Account, 1)
        for subject in ("site:10", "site:11", "site:12"):
            bus.publish(
                db, bus.EventKind.SITE_DOWN, subject, "1", "Site down.", account=account
            )
        uptime.record(db, "site:2", 2, 100, Outcome(False, "Site is inaccessible."))
        bus.publish(
            db, bus.EventKind.SITE_DOWN, "site:13", "1", "Site down.", account=account
        )
        uptime.record(
            db, "service:nginx", None, 100, Outcome(False, "Service is inactive.")
        )
        uptime.record(
            db, "service:nginx", None, 160, Outcome(False, "Service is inactive.")
        )
        bus.publish(
            db, bus.EventKind.UPDATE_AVAILABLE, "panel", "1", "Update available."
        )

    attempts = worker.claim(app.state.db, app.state.settings)
    assert [attempt.kind for attempt in attempts] == [
        bus.EventKind.SERVICE_DOWN,
        bus.EventKind.SITE_DOWN,
    ]
    assert all(
        attempt.user_id == 3 and attempt.channel == "email" for attempt in attempts
    )
    assert attempts[0].message == "nginx is down. Service is inactive."
    with Session(app.state.db) as db:
        assert db.get_one(MonitorTarget, "service:nginx").last_confirmed_up is False
        assert db.get_one(MonitorTarget, "site:2").last_confirmed_up is False
        overflow = db.scalar(
            select(NotificationDelivery).where(
                NotificationDelivery.kind == bus.EventKind.SITE_DOWN,
                NotificationDelivery.account_id == 2,
            )
        )
        assert overflow is not None and overflow.status == "queued"
        assert overflow.last_error == "Waiting for a delivery queue slot."
        assert overflow.due_at is None
        rejected = db.scalar(
            select(NotificationDelivery).where(
                NotificationDelivery.subject == "site:13"
            )
        )
        assert rejected is not None and rejected.status == "failed"
        assert (
            rejected.last_error == "Delivery queue is full." and rejected.due_at is None
        )
    for attempt in attempts:
        worker.finish(app.state.db, attempt, None)
    update, tenant = worker.claim(app.state.db, app.state.settings)
    assert update.kind == bus.EventKind.UPDATE_AVAILABLE
    assert tenant.kind == bus.EventKind.SITE_DOWN
    worker.finish(app.state.db, tenant, None)
    pending = worker.claim(app.state.db, app.state.settings)
    assert [attempt.kind for attempt in pending] == [bus.EventKind.SITE_DOWN] * 2
    assert any("bob.example.test is down" in attempt.message for attempt in pending)


def test_renewal_socket_dispatches_when_database_rejects_audit(
    app: FastAPI, fake_agent: FakeAgent, tmp_path: Path
) -> None:
    engine = app.state.db
    fake_agent.queue_result({"results": [], "installed": {}})
    with engine.begin() as connection:
        connection.execute(
            text("""
            CREATE TRIGGER reject_renewal_audit BEFORE INSERT ON audit_log
            WHEN NEW.action = 'ssl.renew_due'
            BEGIN SELECT RAISE(ABORT, 'audit rejected'); END
        """)
        )

    async def exercise() -> None:
        path = tmp_path / "renew.sock"
        agent = AgentClient(fake_agent.socket_path)
        async with (
            fake_agent.serve(),
            certificates.renewal_listener(path, engine, agent),
        ):
            reader, writer = await asyncio.open_unix_connection(path)
            batch = certificates.RenewalBatch.model_validate_json(await reader.read())
            writer.close()
            await writer.wait_closed()
        assert batch.error is None and batch.result == {"results": []}
        assert batch.persistence_failed
        (call,) = fake_agent.calls
        assert (call["op"], call["params"]) == ("ssl.renew_due", {})

    asyncio.run(exercise())


def test_renewal_socket_recovers_installed_certificate_after_restart(
    app: FastAPI, fake_agent: FakeAgent, tmp_path: Path
) -> None:
    engine = app.state.db
    old_expiry = bus.now() + timedelta(days=7)
    new_expiry = old_expiry + timedelta(days=80)
    with Session(engine) as db, write_transaction(db):
        site = db.get_one(Site, 2)
        site.ssl_enabled = True
        db.add(
            Certificate(
                site_id=site.id, expires_at=old_expiry, last_error="Previous error"
            )
        )

    async def exercise() -> None:
        path = tmp_path / "renew.sock"
        agent = AgentClient(fake_agent.socket_path)
        dispatched = asyncio.Event()

        async def wait_for_disconnect() -> None:
            # The audit must have committed before the agent sees the request.
            with Session(engine) as db:
                row = db.scalar(
                    select(AuditLog).where(AuditLog.action == "ssl.renew_due")
                )
                assert row is not None and row.details == {"source": "socket"}
                assert row.user_id is None and row.ip is None
            dispatched.set()

        fake_agent.queue_response(wait_for_disconnect())
        async with fake_agent.serve():
            async with certificates.renewal_listener(path, engine, agent):
                reader, writer = await asyncio.open_unix_connection(path)
                await asyncio.wait_for(dispatched.wait(), timeout=5)
            assert await reader.read() == b""
            writer.close()
            await writer.wait_closed()

            with Session(engine) as db:
                cert = db.scalar(select(Certificate).where(Certificate.site_id == 2))
                assert (
                    cert.expires_at == old_expiry
                    and cert.last_error == "Previous error"
                )
            # The agent installed the certificate even though the caller
            # disconnected. The next batch skips its order and reports it.
            fake_agent.queue_result(
                {
                    "results": [],
                    "installed": {
                        "bob.example.test": {
                            "user": "bob",
                            "expires_at": new_expiry.isoformat() + "Z",
                        }
                    },
                }
            )
            async with certificates.renewal_listener(path, engine, agent):
                reader, writer = await asyncio.open_unix_connection(path)
                batch = certificates.RenewalBatch.model_validate_json(
                    await reader.read()
                )
                writer.close()
                await writer.wait_closed()
            assert (
                batch.error is None
                and not batch.failed
                and not batch.persistence_failed
            )
            assert batch.result == {"results": []}

    asyncio.run(exercise())
    with Session(engine) as db:
        cert = db.scalar(select(Certificate).where(Certificate.site_id == 2))
        assert cert.expires_at == new_expiry and cert.last_error is None
        attempts = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "ssl.renew_due")
            .order_by(AuditLog.id)
        ).all()
        assert len(attempts) == 2
        row = db.scalar(select(AuditLog).where(AuditLog.action == "ssl.renewal_result"))
        assert row.target == "site:2"
        assert row.details == {
            "batch_id": attempts[-1].target.split(":")[1],
            "status": "reconciled",
        }
        assert db.scalar(select(NotificationDelivery.id)) is None


def test_uptime_backup_quota_ssl_and_update_producers(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(worker, "release_version", lambda: "0.1.0")
    monkeypatch.setattr(
        system,
        "read_update_status",
        lambda *_args, **_kwargs: system.UpdateStatus(
            state="available",
            message="",
            current="0.1.0",
            latest="0.2.0",
            channel="stable",
            auto_update=False,
            checked_at="",
        ),
    )
    with Session(app.state.db) as db, write_transaction(db):
        db.get_one(User, 1).email_verified_at = bus.now()
        db.get_one(User, 2).email_verified_at = bus.now()
        account = db.get_one(Account, 1)
        plan = db.get_one(Plan, account.plan_id)
        plan.inode_limit = 100
        reading = hosting_quota.QuotaReading(
            file_bytes=plan.disk_mb * 2**20 * 94 // 100,
            inodes=89,
            filesystem_enforced=True,
            bandwidth_blocked=False,
            bandwidth_pending=False,
            bandwidth_bytes=0,
            bandwidth_month="2026-12",
            dedicated_ip=None,
        )
        hosting_quota.save_reading(db, account, plan, reading, "", errors={})
        reading.inodes = 90
        hosting_quota.save_reading(db, account, plan, reading, "", errors={})
        reading.inodes = None
        hosting_quota.save_reading(db, account, plan, reading, "", errors={})
        reading.inodes = 95
        hosting_quota.save_reading(db, account, plan, reading, "", errors={})
        db.add(
            Job(
                id=4,
                account_id=1,
                kind="account.backup",
                params={"action": "create"},
                status="running",
            )
        )
        site = db.get_one(Site, 2)
        site.ssl_enabled = True
        db.add(Certificate(site_id=2, expires_at=bus.now() + timedelta(days=7)))
        uptime.record(db, "site:2", 2, 100, Outcome(True, "HTTP 200"))
        uptime.record(db, "site:2", 2, 160, Outcome(False, "HTTP 503"))
        uptime.record(db, "site:2", 2, 220, Outcome(None, "Probe unavailable."))
        uptime.record(db, "site:2", 2, 280, Outcome(True, "HTTP 200"))
        uptime.record(
            db, "service:nginx", None, 280, Outcome(False, "Service is inactive.")
        )
    jobs.finish_job(
        app.state.db,
        4,
        jobs.JobOutcome(error="Agent detail excluded from notification"),
    )
    targets = certificates.begin_renewal(app.state.db, "first", "socket")
    certificates.publish_expirations(app.state.db)
    certificates.publish_expirations(app.state.db)
    certificates.record_renewals(
        app.state.db,
        {"results": [{"domain": "bob.example.test", "status": "failed"}]},
        targets,
        "first",
    )
    worker._poll_update(app.state.db)
    worker._poll_update(app.state.db)
    with Session(app.state.db) as db:
        recipients: dict[str, set[int]] = {}
        for row in db.scalars(select(NotificationDelivery)):
            recipients.setdefault(row.kind, set()).add(row.user_id)
            assert "Agent detail" not in row.message
        assert recipients == {
            "disk_quota": {1, 3},
            "inode_quota": {1, 3},
            "backup_failed": {1, 3},
            "site_down": {2, 3},
            "site_recovered": {2, 3},
            "service_down": {3},
            "ssl_expiring": {2, 3},
            "ssl_renewal_failed": {2, 3},
            "update_available": {3},
        }
    expires = (bus.now() + timedelta(days=90)).isoformat() + "Z"
    certificates.record_renewals(
        app.state.db,
        {
            "results": [
                {
                    "domain": "bob.example.test",
                    "status": "renewed",
                    "expires_at": expires,
                },
            ]
        },
        certificates.begin_renewal(app.state.db, "second", "socket"),
        "second",
    )
    with Session(app.state.db) as db:
        cert = db.scalar(select(Certificate).where(Certificate.site_id == 2))
        assert cert.last_error is None and cert.expires_at.isoformat() + "Z" == expires


def test_update_producer_ignores_stale_status_and_retains_the_latest_receipt(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = app.state.db
    current = bus.now()
    status = system.UpdateStatus(
        state="available",
        message="",
        current="0.1.0",
        latest="0.2.0",
        channel="stable",
        auto_update=False,
        checked_at="",
    )
    monkeypatch.setattr(bus, "now", lambda: current)
    monkeypatch.setattr(system, "read_update_status", lambda *_args, **_kwargs: status)
    monkeypatch.setattr(worker, "release_version", lambda: "0.3.0")
    worker._poll_update(engine)
    assert worker.claim(engine, app.state.settings) == []

    monkeypatch.setattr(worker, "release_version", lambda: status.current)
    worker._poll_update(engine)
    [previous] = worker.claim(engine, app.state.settings)
    worker.finish(engine, previous, None)

    current += bus.COOLDOWN + timedelta(seconds=1)
    status.latest = "0.3.0"
    worker._poll_update(engine)
    [latest] = worker.claim(engine, app.state.settings)
    worker.finish(engine, latest, None)

    current += bus.COOLDOWN + timedelta(seconds=1)
    status.latest = "0.4.0"
    worker._poll_update(engine)
    [failed] = worker.claim(engine, app.state.settings)
    worker.finish(engine, failed, transport.DeliveryError("Unavailable.", retry=False))

    current += worker.RETENTION + timedelta(seconds=1)
    worker._prune(engine)
    status.latest = "0.3.0"
    worker._poll_update(engine)
    assert worker.claim(engine, app.state.settings) == []
    with Session(engine) as db:
        assert list(db.scalars(select(NotificationDelivery.id))) == [latest.id]


@pytest.mark.parametrize("cancelled", [False, True])
def test_unsuccessful_update_alert_requeues_after_cooldown(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, cancelled: bool
) -> None:
    engine = app.state.db
    settings = app.state.settings
    admin = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    current = bus.now()
    monkeypatch.setattr(bus, "now", lambda: current)

    def save_webhook(url: str) -> None:
        response = admin.put(
            ADMIN_ROUTE,
            json={
                "email": True,
                "events": {},
                "webhook": {"url": url, "secret": SECRET},
            },
        )
        assert response.status_code == 200

    def publish() -> None:
        with Session(engine) as db, write_transaction(db):
            bus.publish(
                db,
                bus.EventKind.UPDATE_AVAILABLE,
                "panel",
                "0.2.0",
                "Update available.",
            )

    save_webhook(WEBHOOK)
    publish()
    email, webhook = worker.claim(engine, settings)
    worker.finish(engine, email, None)

    if cancelled:
        save_webhook("https://other.example.test/")
    else:
        error = transport.DeliveryError("Unavailable.")
        worker.finish(engine, webhook, error)
        for delay in worker.RETRIES:
            current += timedelta(seconds=delay)
            publish()  # An outstanding retry still suppresses another update alert.
            [retry] = worker.claim(engine, settings)
            assert retry.id == webhook.id
            worker.finish(engine, retry, error)

    publish()
    assert worker.claim(engine, settings) == []
    current += bus.COOLDOWN + timedelta(seconds=1)
    publish()
    publish()
    [new] = worker.claim(engine, settings)
    assert new.channel == "webhook" and new.id != webhook.id and new.number == 1
    worker.finish(engine, new, None)
    with Session(engine) as db:
        assert db.get_one(NotificationDelivery, webhook.id).status == (
            "cancelled" if cancelled else "failed"
        )

    current += worker.RETENTION + timedelta(seconds=1)
    worker._prune(engine)
    publish()
    assert worker.claim(engine, settings) == []
    with Session(engine) as db:
        assert set(db.scalars(select(NotificationDelivery.id))) == {email.id, new.id}


def test_user_opt_in_controls_new_ip_events(app: FastAPI) -> None:
    with Session(app.state.db) as db, write_transaction(db):
        user = db.get_one(User, 1)
        user.email_verified_at = bus.now()
        auth.record_login_result(db, user, "192.0.2.1", success=True)
        auth._notify_new_login_ip(db, user, "192.0.2.2")
        assert db.scalar(select(NotificationDelivery.id)) is None
        bus.save_preferences(
            db,
            user,
            bus.PreferencesEdit(email=None, events={bus.EventKind.LOGIN_NEW_IP: True}),
            "test-secret",
            "192.0.2.1",
        )
        auth._notify_new_login_ip(db, user, "192.0.2.1")
        auth._notify_new_login_ip(db, user, "192.0.2.2")
        [row] = db.scalars(select(NotificationDelivery)).all()
        assert row.user_id == 1 and row.kind == bus.EventKind.LOGIN_NEW_IP


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.example.test/",
        "https://localhost/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://100.64.1.1/",
        "https://169.254.169.254/",
        "https://0x7f.1/",
        "https://[3fff::1]/",
        "https://user:pass@hooks.example.test/",
        "https://hooks.example.test/#fragment",
    ],
)
def test_webhook_rejects_invalid_destinations(url: str) -> None:
    with pytest.raises(ValueError, match="HTTPS webhook"):
        transport.webhook_endpoint(url)


def test_https_pins_dns_keeps_tls_identity_and_ignores_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exercise() -> None:
        resolver = PublicResolver(1)
        resolve = AsyncMock(
            side_effect=[["8.8.8.8", "127.0.0.1"], ["8.8.8.8"], ["8.8.8.8"]]
        )
        monkeypatch.setattr(resolver, "resolve", resolve)
        reader = asyncio.StreamReader()
        reader.feed_data(
            b"HTTP/1.1 302 Found\r\nLocation: https://other.example.test/\r\n\r\n"
        )
        writer = SimpleNamespace(write=Mock(), drain=AsyncMock(), transport=Mock())
        connection = AsyncMock(return_value=(reader, writer))
        monkeypatch.setattr(transport.asyncio, "open_connection", connection)
        tls = ssl.create_default_context()
        endpoint = transport.webhook_endpoint(WEBHOOK)
        try:
            with pytest.raises(transport.DeliveryError, match="public addresses"):
                await transport.post(endpoint, resolver, tls, 1, b"{}", [])
            with pytest.raises(transport.DeliveryError, match="public addresses"):
                await transport.post(
                    endpoint,
                    resolver,
                    tls,
                    1,
                    b"{}",
                    [],
                    local_addresses=frozenset({"8.8.8.8"}),
                )
            connection.assert_not_called()
            with pytest.raises(transport.DeliveryError, match="HTTP 302") as error:
                await transport.post(endpoint, resolver, tls, 1, b"{}", [])
            assert not error.value.retry
            connection.assert_awaited_once_with(
                "8.8.8.8",
                443,
                flags=socket.AI_NUMERICHOST,
                ssl=tls,
                server_hostname="hooks.example.test",
                limit=transport.MAX_RESPONSE_BYTES,
            )
            request = writer.write.call_args_list[0].args[0]
            assert b"POST /events?instance=primary HTTP/1.1" in request
            assert b"Host: hooks.example.test" in request
            writer.transport.abort.assert_called_once()
        finally:
            resolver.close()

    asyncio.run(exercise())


def test_channel_deliveries_use_smtp_and_signed_https_fakes(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = app.state.settings.model_copy(update={"smtp_from": "panel@example.test"})
    with Session(app.state.db) as db, write_transaction(db):
        user = db.get_one(User, 1)
        user.email_verified_at = bus.now()
        bus.save_preferences(
            db,
            user,
            bus.PreferencesEdit.model_validate(
                {
                    "email": True,
                    "events": {},
                    "telegram": {"token": TOKEN, "chat_id": "-123"},
                    "webhook": {"url": WEBHOOK, "secret": SECRET},
                }
            ),
            settings.secret_key.get_secret_value(),
            "192.0.2.1",
        )
        bus.publish(
            db,
            bus.EventKind.BACKUP_FAILED,
            "account:1",
            "test",
            "Backup failed.",
            user=user,
        )
    attempts = worker.claim(app.state.db, settings)
    smtp = Mock()
    https = AsyncMock()
    monkeypatch.setattr(mailer, "_send", smtp)
    monkeypatch.setattr(transport, "post", https)

    async def exercise() -> None:
        resolver = PublicResolver(1)
        tls = ssl.create_default_context()
        try:
            for attempt in attempts:
                await worker._perform(app.state.db, settings, attempt, resolver, tls)
        finally:
            resolver.close()

    asyncio.run(exercise())
    message = smtp.call_args.args[2]
    assert message["To"] == "alice@example.test"
    assert message.get_content().strip() == "Backup failed."
    telegram, webhook = https.await_args_list
    assert telegram.args[0].host == "api.telegram.org"
    assert telegram.args[0].target == f"/bot{TOKEN}/sendMessage"
    assert json.loads(telegram.args[4])["chat_id"] == "-123"
    payload = webhook.args[4]
    assert json.loads(payload)["event"] == "backup_failed"
    assert webhook.args[5] == [
        (
            "X-Lpanel-Signature",
            "sha256=" + hmac.digest(SECRET.encode(), payload, "sha256").hex(),
        )
    ]


def test_telegram_response_size_ok_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    async def exercise() -> None:
        resolver = PublicResolver(1)
        monkeypatch.setattr(resolver, "resolve", AsyncMock(return_value=["8.8.8.8"]))
        writer = SimpleNamespace(write=Mock(), drain=AsyncMock(), transport=Mock())
        tls = ssl.create_default_context()
        endpoint = transport.Endpoint(
            transport.TELEGRAM_HOST, 443, transport.TELEGRAM_HOST, "/sendMessage"
        )
        connect = AsyncMock()
        monkeypatch.setattr(transport.asyncio, "open_connection", connect)
        for response, expected in [
            (b'{"ok":true}', None),
            (b'{"ok":false}', "Telegram rejected"),
            (
                b'{"ok":true,"padding":"' + b"x" * transport.MAX_RESPONSE_BYTES + b'"}',
                "size limit",
            ),
            (None, "Could not deliver"),
        ]:
            reader = asyncio.StreamReader()
            if response is not None:
                reader.feed_data(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(response)}\r\n\r\n".encode()
                    + response
                )
            connect.return_value = (reader, writer)
            if response is None:
                monkeypatch.setattr(transport, "REQUEST_TIMEOUT", 0.01)
            if expected:
                with pytest.raises(transport.DeliveryError, match=expected):
                    await transport.post(
                        endpoint, resolver, tls, 1, b"{}", [], telegram=True
                    )
            else:
                await transport.post(
                    endpoint, resolver, tls, 1, b"{}", [], telegram=True
                )
        resolver.close()

    asyncio.run(exercise())
