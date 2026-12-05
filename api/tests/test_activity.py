import asyncio
from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session
from test_auth import browser, login
from test_auth import settings as test_settings
from test_client_api import app as client_app
from test_client_api import headers

from lpanel.agent import AgentProtocolError
from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate, migration_config, write_transaction
from lpanel.models import (
    Account,
    AuthAttempt,
    LoginEvent,
    LoginJournalCheckpoint,
    MailSettings,
    Site,
    User,
)
from lpanel.services import auth, login_events, login_history

CLIENT = "https://panel.example.test"
ADMIN = "https://admin.example.test"
RETAINED = timedelta(days=30)
auth_settings = test_settings
activity_app = client_app


def test_disk_usage_is_scoped_and_admin_receives_totals(
    activity_app: FastAPI, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=activity_app), base_url=CLIENT
            ) as client,
        ):
            result = await client.get(
                "/api/client/disk-usage/accounts", headers=headers()
            )
            assert result.json() == [{"id": "1", "username": "alice"}]
            assert (
                await client.get("/api/client/disk-usage/accounts/2", headers=headers())
            ).status_code == 404
            assert (
                await client.get(
                    "/api/admin/disk-usage/accounts/2", headers=headers("admin")
                )
            ).status_code == 403
            assert (
                await client.get(
                    ADMIN + "/api/admin/disk-usage/accounts/2", headers=headers()
                )
            ).status_code in (401, 403)
            assert fake_agent.calls == []

            total = {"bytes": 8192, "inodes": 3}
            report = {
                "measured_at": 1_700_000_000,
                "scan": {
                    "total": total,
                    "complete": True,
                    "directories_truncated": False,
                    "directories": [{"parent": None, "name": "web", "usage": total}],
                },
            }
            fake_agent.queue_result(report)
            response = await client.get(
                "/api/client/disk-usage/accounts/1", headers=headers()
            )
            assert response.status_code == 200, response.text
            assert response.json()["directories"] == report["scan"]["directories"]
            assert response.headers["cache-control"] == "no-store"
            assert fake_agent.calls[-1]["op"] == "account.disk_usage"
            assert fake_agent.calls[-1]["params"] == {"user": "alice"}

            list_response = await client.get(
                ADMIN + "/api/admin/disk-usage/accounts", headers=headers("admin")
            )
            assert list_response.json() == [
                {"id": "1", "username": "alice"},
                {"id": "2", "username": "bob"},
            ]
            fake_agent.queue_result(report)
            response = await client.get(
                ADMIN + "/api/admin/disk-usage/accounts/2", headers=headers("admin")
            )
            assert response.status_code == 200, response.text
            assert response.json() == {
                "total": total,
                "complete": True,
                "measured_at": "2023-11-14T22:13:20Z",
            }
            assert fake_agent.calls[-1]["params"] == {"user": "bob"}

    asyncio.run(exercise())


def test_panel_login_logs_report_actual_results_without_credentials(
    auth_settings: Settings,
) -> None:
    admin = browser(auth_settings, "admin", "192.0.2.100")
    client = browser(auth_settings, "client", "2001:db8::1")
    assert login(client, "customer@example.test", "wrong password").status_code == 401
    assert (
        login(
            client, "private text entered as identifier", "wrong password"
        ).status_code
        == 401
    )
    assert (
        login(client, " CUSTOMER@example.test ", "customer-password").status_code == 200
    )
    assert login(admin, "administrator", "admin-password").status_code == 200

    mine = client.get("/api/client/login-logs")
    assert mine.status_code == 200 and mine.headers["cache-control"] == "no-store"
    events = mine.json()["items"]
    assert [event["success"] for event in events] == [True, False]
    assert all(
        event["source"] == "panel"
        and event["principal"] == "customer@example.test"
        and event["ip"] == "2001:db8::1"
        and event["two_factor_used"] is False
        and event["occurred_at"].endswith("Z")
        for event in events
    )
    response = admin.get("/api/admin/login-logs")
    assert response.status_code == 200, response.text
    assert [
        (event["principal"], event["success"]) for event in response.json()["items"]
    ] == [
        ("admin@example.test", True),
        ("customer@example.test", True),
        (None, False),
        ("customer@example.test", False),
    ]
    assert "private text entered as identifier" not in response.text
    assert "wrong password" not in response.text
    assert (
        admin.get(
            "/api/admin/login-logs", headers={"Host": "panel.example.test"}
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/client/login-logs",
            params={"before_id": response.json()["items"][0]["id"]},
        ).json()["items"]
        == []
    )


def test_login_history_samples_continued_throttling_by_source_bucket(
    auth_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    start = auth.utcnow().replace(hour=12, minute=0, second=0, microsecond=0)
    now = start
    monkeypatch.setattr(auth, "utcnow", lambda: now)
    with Session(create_db_engine(auth_settings.db_url)) as db, db.begin():
        db.add_all(
            AuthAttempt(
                scope="client:login:ip",
                subject="2001:db8::/64",
                attempted_at=start,
            )
            for _ in range(auth.ATTEMPT_LIMIT)
        )

    with browser(auth_settings, "client", "2001:db8::1") as throttled:
        assert (
            login(throttled, "customer@example.test", "correct or not").status_code
            == 429
        )

    # A fresh application instance and another address in the same IPv6 bucket
    # still share the first sample. Continued denials create a new sample later.
    with browser(auth_settings, "client", "2001:db8::2") as throttled:
        for _ in range(auth.ATTEMPT_LIMIT + 1):
            assert login(throttled, "private text", "wrong password").status_code == 429
        now += login_history.THROTTLE_LOG_INTERVAL
        assert login(throttled, "private text", "wrong password").status_code == 429

    with browser(auth_settings, "admin", "192.0.2.100") as admin:
        assert login(admin, "administrator", "admin-password").status_code == 200
        response = admin.get("/api/admin/login-logs")
        assert response.status_code == 200
        failures = [event for event in response.json()["items"] if not event["success"]]
        assert [event["ip"] for event in failures] == [
            "2001:db8::2",
            "2001:db8::/64",
            "2001:db8::1",
        ]
        assert [event["attempt_count"] for event in failures] == [1, 6, 1]
        assert failures[1]["first_seen_at"] == failures[1]["occurred_at"]
        assert all(event["throttle_scope"] == "ip" for event in failures)
        assert all(event["principal"] is None for event in failures)
        assert "private text" not in response.text
    with browser(auth_settings, "client", "192.0.2.101") as client:
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 200
        )
        items = client.get("/api/client/login-logs").json()["items"]
        assert len(items) == 1 and items[0]["success"]


def test_journal_ownership_cursor_deduplication_and_retention(
    activity_app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = activity_app.state.db
    now = auth.utcnow()
    with Session(engine) as db, db.begin():
        db.execute(update(Account).values(created_at=now - timedelta(days=2)))
        db.execute(update(Site).values(created_at=now - timedelta(days=1)))
        db.add(
            MailSettings(
                site_id=2,
                revision=1,
                applied_revision=1,
                applied_config={"mailboxes": [{"local": "inbox", "quota_mb": 100}]},
                config={},
                job_id=2,
            )
        )

    timestamp_cases = [
        ("ssh", "alice", timedelta(hours=2), True),
        ("ssh", "bob", timedelta(days=3), True),
        ("mail", "inbox@bob.example.test", timedelta(hours=1), True),
        ("mail", "unknown@bob.example.test", timedelta(minutes=30), True),
        ("ftp", "bob", timedelta(minutes=5), False),
        ("mail", "inbox@bob.example.test", timedelta(days=1, hours=1), True),
        ("ssh", "alice", timedelta(days=31), True),
    ]
    events = [
        login_events.JournalEvent.model_validate(
            {
                "cursor": f"s={index}",
                "source": source,
                "principal": principal,
                "timestamp_us": (now - age - login_events.EPOCH)
                // timedelta(microseconds=1),
                "ip": "192.0.2.200",
                "success": True,
                "attributable": attributable,
            }
        )
        for index, (source, principal, age, attributable) in enumerate(timestamp_cases)
    ]
    until_us = (now - login_events.EPOCH) // timedelta(microseconds=1)
    batch = login_events.JournalBatch(
        events=events, cursor="s=7", more=False, until_us=until_us
    )
    login_events.store_journal_batch(engine, None, batch)
    replay = batch.model_copy(update={"cursor": "s=8"})
    login_events.store_journal_batch(engine, "s=7", replay)
    with Session(engine) as db:
        rows = list(db.scalars(select(LoginEvent).order_by(LoginEvent.id)))
        assert len(rows) == 6
        assert [row.user_id for row in rows] == [1, None, 2, None, None, None]
        assert db.get(LoginJournalCheckpoint, 1).cursor == "s=8"
    with Session(engine) as db, db.begin():
        db.add(
            LoginEvent(
                user_id=1,
                source="panel",
                external=False,
                success=True,
                occurred_at=now - RETAINED - timedelta(seconds=1),
            )
        )

    admin = TestClient(activity_app, base_url=ADMIN, headers=headers("admin"))
    alice = TestClient(activity_app, base_url=CLIENT, headers=headers())
    bob = TestClient(activity_app, base_url=CLIENT, headers=headers("bob"))
    assert [
        row["source"] for row in alice.get("/api/client/login-logs").json()["items"]
    ] == ["ssh"]
    bob_rows = bob.get("/api/client/login-logs").json()["items"]
    assert [(row["principal"], row["two_factor_used"]) for row in bob_rows] == [
        ("inbox@bob.example.test", None)
    ]
    monkeypatch.setattr(login_events, "PAGE_SIZE", 2)
    first = admin.get("/api/admin/login-logs").json()
    second = admin.get(
        "/api/admin/login-logs", params={"before_id": first["next_before_id"]}
    ).json()
    assert [row["source"] for row in first["items"]] == ["ftp", "mail"]
    assert [row["source"] for row in second["items"]] == ["mail", "ssh"]
    assert first["items"][0]["id"] not in [row["id"] for row in second["items"]]
    login_events.prune(engine)
    with Session(engine) as db:
        assert {row.journal_cursor for row in db.scalars(select(LoginEvent))} == {
            f"s={index}" for index in range(6)
        }


def test_failure_budgets_isolate_owners_across_panel_and_host_events(
    activity_app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(login_history, "MAX_FAILURES_PER_OWNER", 2)
    monkeypatch.setattr(login_history, "MAX_SUCCESSES_PER_OWNER", 2)
    monkeypatch.setattr(login_history, "MAX_UNATTRIBUTED_FAILURES", 1)
    monkeypatch.setattr(login_history, "MAX_AGGREGATE_SOURCES_PER_DAY", 2)
    engine = activity_app.state.db
    now = auth.utcnow().replace(hour=12, minute=0, second=0, microsecond=0)
    monkeypatch.setattr(login_events, "utcnow", lambda: now)
    monkeypatch.setattr(auth, "utcnow", lambda: now - timedelta(minutes=1))
    with Session(engine) as db, write_transaction(db):
        db.execute(update(Account).values(created_at=now - timedelta(days=31)))
        alice = db.get(User, 1)
        bob = db.get(User, 2)
        auth.record_login_result(db, alice, "192.0.2.1", success=False)
        auth.record_login_result(db, alice, "192.0.2.2", success=True)
        auth.record_login_result(db, bob, "192.0.2.3", success=True)
        auth.record_login_result(db, None, "192.0.2.4", success=False)

    def import_event(
        cursor: int,
        principal: str,
        ip: str,
        *,
        source: login_events.ExternalSource = "ssh",
        success: bool = False,
        age: timedelta = timedelta(minutes=2),
    ) -> login_events.JournalEvent:
        return login_events.JournalEvent.model_validate(
            {
                "cursor": f"s={cursor}",
                "source": source,
                "principal": principal,
                "timestamp_us": (now - age - login_events.EPOCH)
                // timedelta(microseconds=1),
                "ip": ip,
                "success": success,
                "attributable": source == "ssh",
            }
        )

    events = [
        import_event(1, "bob", "192.0.2.5", age=timedelta(days=29)),
        import_event(2, "alice", "192.0.2.6", success=True, age=timedelta(days=29)),
        import_event(3, "alice", "192.0.2.7", success=True, age=timedelta(days=1)),
        import_event(4, "alice", "192.0.2.8"),
        import_event(5, "alice", "192.0.2.9"),
        import_event(6, "unknown-one", "2001:db8::1", age=timedelta(minutes=4)),
        import_event(7, "unknown-two", "2001:db8::2", age=timedelta(minutes=3)),
        import_event(8, "unknown-three", "192.0.2.10", source="ftp"),
        import_event(9, "unknown-four", "192.0.2.11"),
        import_event(10, "unknown-five", "192.0.2.12"),
        import_event(11, "unknown", "192.0.2.13", source="ftp", success=True),
    ]
    batch = login_events.JournalBatch(
        events=events,
        cursor="s=11",
        more=False,
        until_us=(now - login_events.EPOCH) // timedelta(microseconds=1),
    )
    login_events.store_journal_batch(engine, None, batch)
    with Session(engine) as db, write_transaction(db):
        for minute in (4, 3):
            monkeypatch.setattr(
                auth, "utcnow", lambda minute=minute: now - timedelta(minutes=minute)
            )
            auth.record_login_result(db, None, "192.0.2.14", success=False)

    with Session(engine) as db:
        alice_rows = login_events.list_events(db, 1, None).items
        bob_rows = login_events.list_events(db, 2, None).items
        admin_rows = login_events.list_events(db, None, None).items
    assert {(row.ip, row.success) for row in alice_rows} == {
        ("192.0.2.1", False),
        ("192.0.2.2", True),
        ("192.0.2.7", True),
        ("192.0.2.9", False),
    }
    assert [(row.ip, row.success) for row in bob_rows] == [
        ("192.0.2.3", True),
        ("192.0.2.5", False),
    ]
    assert any(row.ip == "192.0.2.13" and row.success for row in admin_rows)
    assert any(row.ip == "192.0.2.4" and not row.success for row in admin_rows)
    summaries = {
        (row.source, row.ip): row for row in admin_rows if row.first_seen_at is not None
    }
    assert {key: row.attempt_count for key, row in summaries.items()} == {
        ("ssh", "2001:db8::/64"): 2,
        ("ftp", "192.0.2.10"): 1,
        ("ssh", None): 2,
        ("panel", None): 2,
    }
    summary = summaries["ssh", "2001:db8::/64"]
    assert summary.occurred_at - summary.first_seen_at == timedelta(minutes=1)
    assert summary.principal is None
    assert all(row.first_seen_at is None for row in [*alice_rows, *bob_rows])


def test_journal_checkpoint_does_not_advance_past_cutoff(activity_app: FastAPI) -> None:
    engine = activity_app.state.db
    until_us = (auth.utcnow() - timedelta(minutes=1) - login_events.EPOCH) // timedelta(
        microseconds=1
    )
    event = login_events.JournalEvent(
        cursor="s=1",
        timestamp_us=until_us,
        source="mail",
        principal=None,
        ip=None,
        success=False,
        attributable=False,
    )
    login_events.store_journal_batch(
        engine,
        None,
        login_events.JournalBatch(
            events=[event], cursor="s=1", more=False, until_us=until_us
        ),
    )

    late_event = event.model_copy(
        update={"cursor": "s=2", "timestamp_us": until_us + 1}
    )
    late_batch = login_events.JournalBatch(
        events=[late_event], cursor="s=2", more=False, until_us=until_us
    )
    with pytest.raises(AgentProtocolError):
        login_events.store_journal_batch(engine, "s=1", late_batch)
    with Session(engine) as db:
        assert db.get(LoginJournalCheckpoint, 1).cursor == "s=1"
        assert list(db.scalars(select(LoginEvent.journal_cursor))) == ["s=1"]

    login_events.store_journal_batch(
        engine, "s=1", late_batch.model_copy(update={"until_us": until_us + 1})
    )
    with Session(engine) as db:
        assert db.get(LoginJournalCheckpoint, 1).cursor == "s=2"
        assert list(
            db.scalars(select(LoginEvent.journal_cursor).order_by(LoginEvent.id))
        ) == [
            "s=1",
            "s=2",
        ]


def test_migration_backfills_only_recent_confirmed_panel_logins(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'panel.db'}"
    engine = create_db_engine(db_url, mode="rwc")
    with engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "0042")
        connection.exec_driver_sql(
            "INSERT INTO users (id, role, username, name, password_hash)"
            " VALUES (1, 'admin', 'admin', 'Admin', 'unused')"
        )
        connection.exec_driver_sql(
            "INSERT INTO audit_log (user_id, action, target, details, ip, created_at) VALUES"
            " (1, 'auth.login', 'user:1', '{}', '192.0.2.10', datetime('now', '-5 minutes')),"
            " (NULL, 'auth.login_attempt', 'auth:admin', '{}', '192.0.2.11', datetime('now')),"
            " (1, 'auth.login', 'user:1', '{}', '192.0.2.12', datetime('now', '-31 days'))"
        )
        command.upgrade(config, "0043")
        connection.exec_driver_sql(
            "INSERT INTO login_events (source, external, occurred_at, success, journal_cursor)"
            " VALUES ('ssh', 1, datetime('now'), 1, 's=existing')"
        )
    migrate(db_url)
    migrate(db_url)
    with Session(engine) as session:
        row = session.scalars(
            select(LoginEvent).where(LoginEvent.source == "panel")
        ).one()
        assert (
            session.scalar(
                select(LoginEvent.journal_cursor).where(LoginEvent.source == "ssh")
            )
            == "s=existing"
        )
        assert (
            row.user_id,
            row.principal,
            row.success,
            row.two_factor_used,
            row.ip,
        ) == (
            1,
            "admin",
            True,
            False,
            "192.0.2.10",
        )
