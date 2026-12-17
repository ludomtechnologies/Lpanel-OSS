import asyncio
import socket
import ssl
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from time import time
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import migrate, write_transaction
from lpanel.main import create_app
from lpanel.models import (
    Account,
    MetricBucket,
    MonitorIncident,
    MonitorTarget,
    OutboxEmail,
    Plan,
    Site,
    UptimeMonth,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import SESSION_COOKIE
from lpanel.services import auth, mailer
from lpanel.services.monitoring import metrics, probes, uptime
from lpanel.services.monitoring.probes import Outcome

UP = Outcome(True, "HTTP 200")
DOWN = Outcome(False, "HTTP 503")
UNKNOWN = Outcome(None, "Probe unavailable")


@pytest.fixture
def resolver():
    resolver = probes.SiteResolver(2)
    yield resolver
    resolver.close()


@pytest.fixture
def panel(tmp_path: Path):
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        admin_email="operator@example.test",
        smtp_from="panel@example.test",
    )
    migrate(settings.db_url)
    app = create_app(settings)
    yield app
    app.state.db.dispose()


@pytest.fixture
def site_panel(panel):
    with Session(panel.state.db) as db, write_transaction(db):
        db.add_all(
            [
                User(
                    id=1,
                    email="alice@example.test",
                    name="Alice",
                    password_hash="unused",
                    role="client",
                ),
                Plan(
                    id=1,
                    slug="basic",
                    name="Basic",
                    description="",
                    currency="USD",
                    period="monthly",
                    price_cents=0,
                    disk_mb=512,
                    bandwidth_gb=1,
                    max_sites=3,
                    max_databases=1,
                ),
            ]
        )
        db.flush()
        db.add(Account(id=1, owner_user_id=1, username="alice", plan_id=1))
        db.flush()
        db.add_all(
            Site(
                id=ident,
                account_id=1,
                domain=f"{ident}.example.test",
                php_version="8.3",
            )
            for ident in (1, 2, 3)
        )
    return panel


def test_rollups_use_each_metrics_sample_count_and_retire_old_buckets(panel):
    first = int(datetime(2026, 1, 1, tzinfo=UTC).timestamp())
    engine = panel.state.db
    key = 'disk.space.8:0 /data "store".used'
    with Session(engine) as db:
        for at, values in [
            (first, {"cpu.total": 20.0, key: 12.0}),
            (first + 15, {"cpu.total": 40.0}),
            (first + 15, {"cpu.total": 100.0}),
            (first + 30, {"cpu.total": 60.0, key: 18.0}),
        ]:
            with write_transaction(db):
                metrics.record_server_sample(
                    db,
                    panel.state.settings,
                    "panel",
                    "Panel server",
                    metrics.Sample(at=at, values=values),
                    now=at,
                )

        with db.begin():
            for window in ("1h", "24h", "7d", "30d"):
                history = metrics.history(db, "panel", window, key, first + 45)
                assert history is not None
                assert [point.value for point in history.points] == (
                    [12.0, 18.0] if window == "1h" else [15.0]
                )
                assert history.latest["cpu.total"] == 60.0
            cpu = metrics.history(db, "panel", "24h", None, first + 45)
            assert cpu and cpu.points[0].value == 40.0
        with write_transaction(db):
            metrics.prune(db, first + 3600 + 45)
        with db.begin():
            assert db.scalar(select(func.count()).select_from(MetricBucket)) == 3
        with write_transaction(db):
            metrics.prune(db, first + 31 * 86400)
        assert db.scalar(select(func.count()).select_from(MetricBucket)) == 0


@pytest.mark.parametrize("agent_available", [True, False])
def test_metrics_worker_polls_the_agent_and_expires_history(
    panel, fake_agent, monkeypatch, agent_available
):
    now = int(time())
    engine = panel.state.db
    settings = panel.state.settings
    old = now - 31 * 86400
    with Session(engine) as db, write_transaction(db):
        metrics.record_server_sample(
            db,
            settings,
            "panel",
            "Panel server",
            metrics.Sample(at=old, values={"cpu.total": 12}),
            now=old,
        )

    async def run_once():
        stop = asyncio.Event()

        async def reply():
            stop.set()
            if agent_available:
                return {"ok": True, "result": {"at": now, "values": {"cpu.total": 42}}}
            return {
                "ok": False,
                "error": {"code": "internal", "message": "unavailable"},
            }

        fake_agent.queue_response(reply())
        async with fake_agent.serve(), asyncio.timeout(5):
            await metrics.run(
                engine, AgentClient(fake_agent.socket_path), settings, stop
            )

    monkeypatch.setattr(metrics, "POLL_INTERVAL", 0.01)
    asyncio.run(run_once())
    assert [(call["op"], call["params"]) for call in fake_agent.calls] == [
        ("monitoring.sample", {})
    ]
    with Session(engine) as db:
        history = metrics.history(db, "panel", "30d", None, now)
        assert history is not None
        assert [point.value for point in history.points] == (
            [42] if agent_available else []
        )
        assert db.scalar(select(func.count()).select_from(MetricBucket)) == (
            4 if agent_available else 0
        )


def test_sustained_thresholds_email_once_per_crossing_across_transactions(panel):
    first = int(time())
    engine = panel.state.db
    settings = panel.state.settings
    for index, value in enumerate([95, 92, 91, 94, 89, 84, 81, 82, 83]):
        at = first + index * 15
        with Session(engine) as db, write_transaction(db):
            metrics.record_server_sample(
                db,
                settings,
                "panel",
                "Panel server",
                metrics.Sample(at=at, values={"cpu.total": value}),
                now=at,
            )
    with Session(engine) as db:
        emails = list(db.scalars(select(OutboxEmail).order_by(OutboxEmail.id)))
        assert len(emails) == 2
        _, sender = mailer.validate_relay(settings)
        for email, content in zip(
            emails,
            ["CPU above threshold (91.0%)", "CPU recovered (82.0%)"],
            strict=True,
        ):
            message = mailer._render(settings, email, sender)
            assert email.to == settings.admin_email
            assert content in message.as_string()


def test_uptime_accounts_for_month_boundaries_and_monitoring_gaps(panel):
    first = int(datetime(2026, 1, 31, 23, 59, 30, tzinfo=UTC).timestamp())
    engine = panel.state.db
    target = "service:nginx"
    with Session(engine) as db:
        for offset, status in [
            (0, UP),
            (60, DOWN),
            (120, DOWN),
            (420, DOWN),
            (480, UP),
            (540, UNKNOWN),
        ]:
            with write_transaction(db):
                uptime.record(db, target, None, first + offset, status)
        now = first + 540
        with db.begin():
            jan = uptime.report(db, "2026-01", None, now).services[0]
            feb = uptime.report(db, "2026-02", None, now).services[0]
            assert (jan.uptime_percent, jan.observed_seconds, jan.downtime_seconds) == (
                100.0,
                30,
                0,
            )
            assert (feb.uptime_percent, feb.observed_seconds, feb.downtime_seconds) == (
                20.0,
                150,
                120,
            )
            assert feb.status == "unknown"
            incidents = uptime.incidents(db, target, None)
            assert incidents
            assert [
                (
                    incident.started_at - first,
                    incident.ended_at - first,
                    incident.recovery_observed,
                )
                for incident in incidents.items
                if incident.ended_at is not None
            ] == [(420, 480, True), (60, 120, False)]


def test_site_probe_pins_the_public_address_and_does_not_follow_redirects(
    monkeypatch, resolver
):
    async def check():
        def addresses(host, port, family, type):
            assert (host, port, family, type) == (
                "site.example.test.",
                443,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM,
            )
            return [
                (socket.AF_INET, type, 6, "", ("127.0.0.1", port)),
                (socket.AF_INET6, type, 6, "", ("::ffff:127.0.0.1", port, 0, 0)),
                (socket.AF_INET, type, 6, "", ("8.8.8.8", port)),
            ]

        tls = ssl.create_default_context()
        monkeypatch.setattr(socket, "getaddrinfo", addresses)
        status = AsyncMock(return_value=302)
        monkeypatch.setattr(probes, "_status_at", status)
        assert await probes.check_site(
            "site.example.test", True, tls, resolver, 1
        ) == Outcome(True, "HTTP 302")
        status.assert_awaited_once_with("site.example.test", "8.8.8.8", 443, tls)
        assert not probes.public_destination("224.0.0.1")
        assert not probes.public_destination("169.254.169.254")
        assert not probes.public_destination("64:ff9b::a9fe:a9fe")
        assert not probes.public_destination("2002:a9fe:a9fe::1")
        status.reset_mock()
        assert (
            await probes.check_site("invalid\r\nhost.test", False, tls, resolver, 1)
        ).up is None
        status.assert_not_awaited()

    asyncio.run(check())


def test_site_dns_timeouts_do_not_open_incidents_or_count_as_downtime(
    site_panel, monkeypatch, resolver
):
    engine = site_panel.state.db
    at = int(datetime(2026, 2, 1, tzinfo=UTC).timestamp())

    async def stalled_dns(*args):
        await asyncio.Event().wait()

    async def check():
        monkeypatch.setattr(probes, "PROBE_TIMEOUT", 0.02)
        monkeypatch.setattr(probes, "ADDRESS_TIMEOUT", 0.01)
        monkeypatch.setattr(resolver, "resolve", stalled_dns)
        http = AsyncMock()
        monkeypatch.setattr(probes, "_status_at", http)
        tls = ssl.create_default_context()
        for offset in (60, 120):
            result = await probes.check_site("1.example.test", True, tls, resolver, 1)
            assert result == Outcome(None, "DNS lookup was unavailable.")
            with Session(engine) as db, write_transaction(db):
                uptime.record(db, "site:1", 1, at + offset, result)
        http.assert_not_awaited()

    with Session(engine) as db, write_transaction(db):
        uptime.record(db, "site:1", 1, at, UP)
    asyncio.run(check())
    with Session(engine) as db:
        report = uptime.report(db, None, None, at + 120)
        row = next(row for row in report.sites if row.key == "site:1")
        assert (row.status, row.observed_seconds, row.downtime_seconds) == (
            "unknown",
            0,
            0,
        )
        assert db.scalar(select(func.count()).select_from(MonitorIncident)) == 0


@pytest.mark.parametrize(
    ("dns_error", "expected"),
    [(socket.EAI_AGAIN, None), (socket.EAI_NONAME, False), (None, False)],
)
def test_probe_distinguishes_resolver_errors_from_http_timeout(
    monkeypatch, resolver, dns_error, expected
):
    def addresses(*args):
        if dns_error is not None:
            raise socket.gaierror(dns_error, "DNS answer unavailable")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", addresses)

    async def check():
        loop = asyncio.get_running_loop()
        real_time = loop.time
        advance = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_time() + advance)

        async def stalled_http(*args):
            nonlocal advance
            advance = probes.PROBE_TIMEOUT + 1
            await asyncio.Event().wait()

        http = AsyncMock(side_effect=stalled_http)
        monkeypatch.setattr(probes, "_status_at", http)
        result = await probes.check_site(
            "site.example.test", True, ssl.create_default_context(), resolver, 1
        )
        assert result.up is expected
        assert http.await_count == (1 if dns_error is None else 0)

    asyncio.run(check())


def test_timed_out_dns_keeps_owner_capacity_until_native_lookup_exits(
    site_panel, monkeypatch, resolver
):
    engine = site_panel.state.db
    with Session(engine) as db, write_transaction(db):
        db.add(
            User(
                id=2,
                email="bob@example.test",
                name="Bob",
                password_hash="unused",
                role="client",
            )
        )
        db.flush()
        db.add_all(
            [
                Account(id=2, owner_user_id=1, username="alice2", plan_id=1),
                Account(id=3, owner_user_id=2, username="bob", plan_id=1),
            ]
        )
        db.flush()
        db.get_one(Site, 2).account_id = 2
        db.add_all(
            Site(
                id=ident,
                account_id=3,
                domain=f"{ident}.example.test",
                php_version="8.3",
            )
            for ident in (4, 5)
        )

    async def check():
        stop = asyncio.Event()
        release_dns = Event()
        started = []
        now = int(time())

        def addresses(host, port, family, kind):
            started.append(host)
            if (
                host in {"1.example.test.", "2.example.test."}
                and not release_dns.is_set()
            ):
                release_dns.wait()
                raise socket.gaierror(socket.EAI_AGAIN, "DNS answer unavailable")
            return [(socket.AF_INET, kind, 6, "", ("8.8.8.8", port))]

        async def wait_for_sites():
            while True:
                with Session(engine) as db:
                    states = dict(
                        db.execute(
                            select(MonitorTarget.site_id, MonitorTarget.up).where(
                                MonitorTarget.checked_at == now
                            )
                        ).all()
                    )
                if len(states) == 5:
                    return states
                await asyncio.sleep(0.005)

        # Keep the one-minute database cadence, while starting the worker promptly.
        clock = asyncio.get_running_loop().time
        offset = 0
        monkeypatch.setattr(
            asyncio.get_running_loop(), "time", lambda: clock() + offset
        )
        monkeypatch.setattr(uptime, "time", lambda: now)
        monkeypatch.setattr(uptime, "SITE_SCAN_INTERVAL", 0.01)
        monkeypatch.setattr(uptime, "PARALLEL_SITE_PROBES", 2)
        monkeypatch.setattr(probes, "PROBE_TIMEOUT", 0.25)
        monkeypatch.setattr(probes, "ADDRESS_TIMEOUT", 0.1)
        monkeypatch.setattr(socket, "getaddrinfo", addresses)
        monkeypatch.setattr(probes, "_status_at", AsyncMock(return_value=200))

        async with asyncio.TaskGroup() as workers:
            workers.create_task(uptime._run_sites(engine, stop, resolver))
            try:
                await asyncio.sleep(0)
                offset = uptime.INTERVAL
                async with asyncio.timeout(3):
                    assert await wait_for_sites() == {
                        1: None,
                        2: None,
                        3: None,
                        4: True,
                        5: True,
                    }
                    assert sorted(started) == [
                        f"{ident}.example.test." for ident in (1, 2, 4, 5)
                    ]
                    release_dns.set()
                    # Wait for the timed-out calls to give back their capacity.
                    while resolver._by_owner:
                        await asyncio.sleep(0.005)
                    now += uptime.INTERVAL
                    assert await wait_for_sites() == dict.fromkeys(range(1, 6), True)
            finally:
                release_dns.set()
                stop.set()

    asyncio.run(check())


def test_uptime_keeps_monthly_coverage_across_sustained_probe_saturation(
    site_panel, monkeypatch, resolver
):
    engine = site_panel.state.db
    site_count = 500
    first = datetime(2026, 2, 1, tzinfo=UTC)
    with Session(engine) as db, write_transaction(db):
        db.get_one(Plan, 1).max_sites = site_count
        db.add_all(
            Site(
                id=ident,
                account_id=1,
                domain=f"{ident}.example.test",
                php_version="8.3",
                created_at=first,
            )
            for ident in range(4, site_count + 1)
        )
        for site in db.scalars(select(Site).where(Site.id <= 3)):
            site.created_at = first

    async def check():
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        started = loop.time()
        elapsed = 0
        completed = Counter()
        active = set()
        peak = 0

        async def site_probe(hostname, https, tls, resolver, owner_id):
            nonlocal peak
            assert hostname not in active
            active.add(hostname)
            peak = max(peak, len(active))
            await asyncio.sleep(probes.PROBE_TIMEOUT)
            active.remove(hostname)
            completed[hostname] += 1
            return UP

        async def run_db(func, *args):
            return func(*args)

        monkeypatch.setattr(loop, "time", lambda: started + elapsed)
        monkeypatch.setattr(uptime, "time", lambda: first.timestamp() + elapsed)
        monkeypatch.setattr(uptime.asyncio, "to_thread", run_db)
        monkeypatch.setattr(probes, "check_site", site_probe)

        async with asyncio.TaskGroup() as workers:
            workers.create_task(uptime._run_sites(engine, stop, resolver))
            try:
                await asyncio.sleep(0)
                for elapsed in range(1, uptime.INTERVAL + 4 * uptime.MAX_GAP):
                    # Give wakeups, probes and their SQLite writes time to settle
                    # at each simulated second before advancing the clock.
                    for _ in range(16):
                        await asyncio.sleep(0)
                    if len(completed) == site_count and min(completed.values()) >= 3:
                        break
                assert len(completed) == site_count and min(completed.values()) >= 3
                assert peak == uptime.PARALLEL_SITE_PROBES
            finally:
                stop.set()
                elapsed += probes.PROBE_TIMEOUT

        with Session(engine) as db:
            totals = list(db.scalars(select(UptimeMonth)))
            assert len(totals) == site_count
            assert all(
                total.up_seconds == total.observed_seconds >= 2 * uptime.INTERVAL
                for total in totals
            )

    asyncio.run(check())


def test_uptime_workers_keep_checking_services_and_sites_while_a_probe_is_slow(
    site_panel, fake_agent, monkeypatch
):
    engine = site_panel.state.db

    async def check():
        stop = asyncio.Event()
        release_slow_probe = asyncio.Event()
        now = int(datetime(2026, 2, 1, tzinfo=UTC).timestamp())
        active = set()
        calls = []

        async def site_probe(hostname, https, tls, resolver, owner_id):
            assert owner_id == 1
            assert hostname not in active
            active.add(hostname)
            calls.append(hostname)
            try:
                assert len(active) <= 2
                if hostname == "1.example.test":
                    await release_slow_probe.wait()
                else:
                    await asyncio.sleep(0)
                return UP
            finally:
                active.remove(hostname)

        async def wait_for_checks(at):
            keys = ("service:nginx", "site:2", "site:3")
            while True:
                with Session(engine) as db:
                    observed = list(
                        db.scalars(
                            select(MonitorTarget.checked_at).where(
                                MonitorTarget.key.in_(keys)
                            )
                        )
                    )
                if observed == [at] * len(keys):
                    return
                await asyncio.sleep(0.005)

        monkeypatch.setattr(uptime, "time", lambda: now)
        monkeypatch.setattr(uptime, "INTERVAL", 0.02)
        monkeypatch.setattr(uptime, "SITE_SCAN_INTERVAL", 0.01)
        monkeypatch.setattr(uptime, "PARALLEL_SITE_PROBES", 2)
        monkeypatch.setattr(probes, "check_site", site_probe)
        monkeypatch.setattr(probes, "service_names", AsyncMock(return_value=["nginx"]))
        monkeypatch.setattr(probes, "check_service", AsyncMock(return_value=UP))

        async with asyncio.TaskGroup() as workers:
            workers.create_task(
                uptime.run(engine, AgentClient(fake_agent.socket_path), stop)
            )
            try:
                async with asyncio.timeout(3):
                    await wait_for_checks(now)
                    for _ in range(3):
                        now += 60
                        await wait_for_checks(now)
                    assert active == {"1.example.test"}
                    assert (
                        calls
                        == ["1.example.test"] + ["2.example.test", "3.example.test"] * 4
                    )
                    with Session(engine) as db:
                        report = uptime.report(db, None, None, now)
                        rows = {row.key: row for row in report.sites + report.services}
                        for key in ("site:2", "site:3", "service:nginx"):
                            assert (rows[key].status, rows[key].observed_seconds) == (
                                "up",
                                180,
                            )
            finally:
                stop.set()
                release_slow_probe.set()

    asyncio.run(check())


def test_monitoring_api_enforces_admin_host_and_client_ownership(panel, monkeypatch):
    now = int(time()) // 15 * 15 + 8
    monkeypatch.setattr("lpanel.routers.admin.monitoring.time", lambda: now)
    with Session(panel.state.db) as db, write_transaction(db):
        db.add(
            Plan(
                id=1,
                slug="basic",
                name="Basic",
                description="",
                currency="USD",
                period="monthly",
                price_cents=0,
                disk_mb=512,
                bandwidth_gb=1,
                max_sites=1,
                max_databases=1,
            )
        )
        for ident, username in [(1, "alice"), (2, "bob"), (3, "admin")]:
            db.add(
                User(
                    id=ident,
                    email=f"{username}@example.test",
                    username=username if ident == 3 else None,
                    name=username,
                    password_hash="unused",
                    role="admin" if ident == 3 else "client",
                )
            )
        db.flush()
        for ident, username in [(1, "alice"), (2, "bob"), (3, "admin")]:
            db.add(
                LoginSession(
                    user_id=ident,
                    token_hash=auth.token_hash(username),
                    csrf_token=f"{username}-csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )
            if ident != 3:
                db.add(
                    Account(id=ident, owner_user_id=ident, username=username, plan_id=1)
                )
        db.flush()
        db.add_all(
            [
                Site(
                    id=1, account_id=1, domain="alice.example.test", php_version="8.3"
                ),
                Site(id=2, account_id=2, domain="bob.example.test", php_version="8.3"),
            ]
        )
        db.flush()
        for ident in (1, 2):
            uptime.record(db, f"site:{ident}", ident, now, DOWN)
        for index in range(65):
            at = now - (64 - index) * 15
            metrics.record_server_sample(
                db,
                panel.state.settings,
                "panel",
                "Panel server",
                metrics.Sample(
                    at=at,
                    values={
                        "cpu.total": float(index),
                        "cpu.core.0": float(index),
                        "load.1m": 0.25,
                        "memory.percent": 60.0,
                        "disk.space.root /.percent": 75.0,
                        "network.eno1.rx_bytes_per_s": 2_000_000.0,
                        "network.eno1.tx_bytes_per_s": 1_000_000.0,
                        "network.eth0.rx_bytes_per_s": 2.0,
                        "network.lo.rx_bytes_per_s": 10_000_000.0,
                        "disk.io.sda.read_bytes_per_s": 3_000_000.0,
                        "disk.io.sda.write_bytes_per_s": 4_000_000.0,
                        "disk.io.sdb.write_ops_per_s": 10.0,
                    },
                ),
                now=at,
            )
        metrics.record_server_sample(
            db,
            panel.state.settings,
            "node:01",
            "Web node",
            metrics.Sample(at=now, values={"cpu.total": 32.0}),
            now=now,
        )

    def client(host, token):
        return TestClient(
            panel,
            base_url=f"https://{host}.example.test",
            headers={"Cookie": f"{SESSION_COOKIE}={token}"},
        )

    servers_url = "/api/admin/monitoring/servers"
    assert client("panel", "admin").get(servers_url).status_code == 403
    assert client("admin", "alice").get(servers_url).status_code == 401
    admin = client("admin", "admin")
    assert [row["key"] for row in admin.get(servers_url).json()] == ["panel", "node:01"]
    history = admin.get(f"{servers_url}/node:01?window=1h&metric=cpu.total")
    assert history.status_code == 200
    assert history.json()["points"][0]["value"] == 32.0
    samples_url = f"{servers_url}/panel/samples"
    assert client("panel", "admin").get(samples_url).status_code == 403
    assert client("admin", "alice").get(samples_url).status_code == 401
    assert (
        TestClient(panel, base_url="https://admin.example.test")
        .get(samples_url)
        .status_code
        == 401
    )
    assert admin.get(f"{servers_url}/unknown/samples").status_code == 404
    monthly = admin.get(samples_url, params={"window": "30d", "breakdown": "true"})
    assert monthly.status_code == 200
    assert monthly.json()["step"] == 3600
    assert monthly.json()["latest"]["network.eth0.rx_bytes_per_s"] == 2.0
    assert "network.lo.rx_bytes_per_s" not in monthly.json()["latest"]
    assert admin.get(samples_url, params={"after": -1}).status_code == 422
    response = admin.get(samples_url)
    assert response.headers["Cache-Control"] == "no-store"
    sample = response.json()
    assert (
        sample["step"],
        len(sample["buckets"]),
        sample["sampled_at"],
        sample["cores"],
    ) == (15, 60, now, 1)
    assert (sample["interfaces"], sample["disks"]) == (["eno1", "eth0"], ["sda"])
    newest = sample["buckets"][-1]
    assert newest == {
        "at": now - 8,
        "values": {
            "cpu.total": 64.0,
            "load.1m": 0.25,
            "memory.percent": 60.0,
            "disk.space.root /.percent": 75.0,
            "network.eno1.rx_bytes_per_s": 2_000_000.0,
            "network.eno1.tx_bytes_per_s": 1_000_000.0,
            "disk.io.sda.read_bytes_per_s": 3_000_000.0,
            "disk.io.sda.write_bytes_per_s": 4_000_000.0,
        },
    }
    delta = admin.get(
        samples_url, params={"after": newest["at"], "network": "eno1", "disk": "sda"}
    ).json()
    assert delta["buckets"] == [newest]
    changed = admin.get(
        samples_url, params={"after": newest["at"], "network": "missing", "disk": "sda"}
    ).json()
    assert len(changed["buckets"]) == 60
    other = admin.get(samples_url, params={"network": "eth0"}).json()
    assert other["latest"]["network.eth0.rx_bytes_per_s"] == 2.0
    assert "network.eno1.rx_bytes_per_s" not in other["latest"]
    for window, step in [("1h", 15), ("24h", 120), ("7d", 900)]:
        result = admin.get(samples_url, params={"window": window}).json()
        assert result["step"] == step
        assert result["buckets"][-1]["at"] == now // step * step
        assert result["latest"] == sample["latest"]
    node = admin.get(f"{servers_url}/node:01/samples").json()
    assert node["sampled_at"] == now
    assert node["buckets"] == [{"at": now - 8, "values": {"cpu.total": 32.0}}]
    assert (
        admin.get("/api/admin/monitoring/uptime/site:2/incidents").json()["items"][0][
            "reason"
        ]
        == "HTTP 503"
    )
    assert admin.get("/api/admin/monitoring/uptime?month=2026-13").status_code == 422
    alice = client("panel", "alice")
    report = alice.get("/api/client/sites/uptime").json()
    assert not report["services"]
    assert [row["label"] for row in report["sites"]] == ["alice.example.test"]
    assert (
        alice.get("/api/client/sites/1/uptime/incidents").json()["items"][0]["reason"]
        == "HTTP 503"
    )
    assert alice.get("/api/client/sites/2/uptime/incidents").status_code == 404

    with Session(panel.state.db) as db, write_transaction(db):
        site = db.get_one(Site, 2)
        stale_check = uptime.SiteCheck(
            uptime.SiteProbe.from_site(site, 2), DOWN, now + 60
        )
        db.delete(site)
    with Session(panel.state.db) as db, write_transaction(db):
        db.add(Site(id=2, account_id=1, domain="bob.example.test", php_version="8.3"))
    uptime._save_sites(panel.state.db, [stale_check])
    with Session(panel.state.db) as db:
        assert db.get(MonitorTarget, "site:2") is None
        assert db.get(MonitorIncident, ("site:2", now)) is None


def test_traffic_routes_scope_reports_and_recheck_ownership(site_panel, fake_agent):
    app = site_panel
    app.state.agent = AgentClient(fake_agent.socket_path)
    remote_id = 9007199254740993
    with Session(app.state.db) as db, write_transaction(db):
        db.add_all(
            [
                User(
                    id=2,
                    name="Bob",
                    email="bob@example.test",
                    role="client",
                    password_hash="unused",
                ),
                User(
                    id=3,
                    name="Admin",
                    username="admin",
                    role="admin",
                    password_hash="unused",
                ),
            ]
        )
        db.flush()
        db.add(Account(id=2, owner_user_id=2, username="bob", plan_id=1))
        for user_id, token in ((1, "alice"), (3, "admin")):
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=auth.token_hash(token),
                    csrf_token="csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )
        db.flush()
        db.add(
            Site(
                id=remote_id, account_id=2, domain="bob.example.test", php_version="8.3"
            )
        )

    zero = {"hits": 0, "pages": 0, "visits": 0, "bytes": 0}
    report = {
        "month": "2026-12",
        "totals": zero,
        "collected_at": 1,
        "processed_through": None,
        "unique_visitors": 0,
        "visits_approximate": False,
        "days": {},
        "top_pages": [],
        "referrers": [],
        "user_agents": [],
        "countries": None,
        "statuses": {},
    }

    def browser(host, token):
        return AsyncClient(
            transport=ASGITransport(app=app),
            base_url=f"https://{host}.example.test",
            headers={"Cookie": f"{SESSION_COOKIE}={token}"},
        )

    async def change_owner():
        with Session(app.state.db) as db, write_transaction(db):
            db.get_one(Account, 1).owner_user_id = 2
        return {"ok": True, "result": report}

    async def check():
        admin_url = "/api/admin/traffic/sites"
        client_url = "/api/client/traffic/sites"
        async with (
            fake_agent.serve(),
            browser("admin", "admin") as admin,
            browser("panel", "admin") as wrong_host,
            browser("panel", "alice") as alice,
        ):
            assert (await wrong_host.get(f"{admin_url}/1")).status_code == 403
            assert (await alice.get(f"{admin_url}/1")).status_code == 403
            listed = (await admin.get(admin_url)).json()["items"]
            assert [site["id"] for site in listed] == [str(remote_id), "3", "2", "1"]
            assert [
                site["id"] for site in (await alice.get(client_url)).json()["items"]
            ] == ["3", "2", "1"]
            assert (await alice.get(f"{client_url}/{remote_id}")).status_code == 404
            assert (await alice.get(f"{client_url}/1?month=2026-13")).status_code == 422
            assert not fake_agent.calls

            complete = {**report, "processed_through": 1}
            fake_agent.queue_result(complete)
            response = await admin.get(f"{admin_url}/{remote_id}?month=2026-12")
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            assert response.json() == complete
            assert fake_agent.calls[-1]["op"] == "traffic.report"
            assert fake_agent.calls[-1]["params"] == {
                "user": "bob",
                "domain": "bob.example.test",
                "month": "2026-12",
                "client_id": None,
            }

            fake_agent.queue_result(report)
            response = await alice.get(f"{client_url}/1?month=2026-12&client_id=2")
            assert response.json() == report
            assert fake_agent.calls[-1]["params"]["client_id"] == 1
            fake_agent.queue_error("internal", "private log path")
            failure = await alice.get(f"{client_url}/1?month=2026-12")
            assert failure.status_code == 503
            assert "private log path" not in failure.text
            fake_agent.queue_response(change_owner())
            assert (await alice.get(f"{client_url}/1?month=2026-12")).status_code == 404

    asyncio.run(check())
