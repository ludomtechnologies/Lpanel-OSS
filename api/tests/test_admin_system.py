from __future__ import annotations

import asyncio
import json
import os
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from conftest import AgentCall
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from pydantic import JsonValue
from sqlalchemy import insert, select
from sqlalchemy.orm import Session
from starlette.types import Message, Scope
from typer.testing import CliRunner

from lpanel import cli
from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate
from lpanel.main import create_app
from lpanel.middleware import API_BODY_LIMIT, REBUILD_BODY_LIMIT
from lpanel.models import Account, AuditLog, Plan, RebuildDispatch, Site, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import hosted_config, system
from lpanel.services.auth import token_hash, utcnow

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeAgent

ADMIN_COOKIES = {SESSION_COOKIE: "admin-session", CSRF_COOKIE: "admin-csrf"}
ADMIN_HEADERS = {CSRF_HEADER: "admin-csrf"}
REBUILD_PLAN = {"create": [], "change": [], "delete": [], "unmanaged": []}
UPDATE_ATTEMPT_ID = "a" * 32


def rebuild_apply_params(call: AgentCall) -> dict[str, JsonValue]:
    params = call["params"].copy()
    assert isinstance(params.pop("dispatch_deadline_ns"), int)
    return params


@pytest.fixture
def settings(tmp_path: Path, fake_agent: FakeAgent) -> Settings:
    config = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        agent_socket=fake_agent.socket_path,
    )
    migrate(config.db_url)
    with Session(create_db_engine(config.db_url)) as db, db.begin():
        db.add_all(
            [
                User(
                    id=1,
                    username="operator",
                    name="Operator",
                    role="admin",
                    password_hash="unused",
                ),
                User(
                    id=2,
                    email="owner@example.test",
                    name="Owner",
                    role="client",
                    password_hash="unused",
                ),
                Plan(
                    id=1,
                    slug="small",
                    name="Small",
                    description="",
                    price_cents=0,
                    currency="USD",
                    period="monthly",
                    disk_mb=100,
                    bandwidth_gb=1,
                    max_sites=2000,
                    max_databases=1,
                ),
            ]
        )
        db.flush()
        for user_id, role in [(1, "admin"), (2, "client")]:
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=token_hash(f"{role}-session"),
                    csrf_token=f"{role}-csrf",
                    ip="192.0.2.1",
                    user_agent="Test",
                    expires_at=utcnow() + timedelta(hours=1),
                )
            )
        db.add_all(
            [
                Account(id=1, owner_user_id=2, plan_id=1, username="activeuser"),
                Account(
                    id=2,
                    owner_user_id=2,
                    plan_id=1,
                    username="pauseduser",
                    status="suspended",
                ),
            ]
        )
        db.flush()
        db.add(
            Site(
                account_id=2,
                domain="example.test",
                php_version="8.3",
                aliases=["www.example.test"],
            )
        )
    return config


def test_system_routes_require_admin_host_role_and_csrf(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    routes = [
        ("GET", "/system/info"),
        ("GET", "/system/services/nginx"),
        ("GET", "/updates"),
        ("POST", "/system/services/nginx/restart"),
        ("POST", "/system/rebuild"),
        ("POST", "/updates/check"),
        ("POST", "/updates/apply"),
    ]
    with TestClient(
        create_app(settings), base_url=f"https://{settings.admin_domain}"
    ) as api:
        for method, route in routes:
            path = f"/api/admin{route}"
            assert api.request(method, path).status_code == 401
            api.cookies.set(SESSION_COOKIE, "client-session")
            assert api.request(method, path).status_code == 401
            api.cookies.update(ADMIN_COOKIES)
            assert (
                api.request(
                    method,
                    path,
                    headers=ADMIN_HEADERS | {"Host": settings.panel_domain},
                ).status_code
                == 403
            )
            if method == "POST":
                assert api.post(path).status_code == 403
            api.cookies.clear()
    assert fake_agent.calls == []
    with Session(create_db_engine(settings.db_url)) as db:
        assert db.scalars(select(AuditLog)).all() == []


@pytest.mark.parametrize(
    ("path", "limit", "error"),
    [
        ("/api/admin/system/rebuild", REBUILD_BODY_LIMIT, "Rebuild"),
        ("/api/admin/system/rebuild/", REBUILD_BODY_LIMIT, "Rebuild"),
        ("/api/admin/updates/apply", API_BODY_LIMIT, "API"),
        ("/api/health", API_BODY_LIMIT, "API"),
        ("/api", API_BODY_LIMIT, "API"),
    ],
)
@pytest.mark.parametrize("framing", ["chunked", "declared", "underreported"])
def test_api_body_limit_rejects_before_routing(
    settings: Settings, path: str, limit: int, error: str, framing: str
) -> None:
    headers = [
        (b"host", settings.admin_domain.encode()),
        (b"content-type", b"application/json"),
    ]
    if framing == "chunked":
        headers.append((b"transfer-encoding", b"chunked"))
    else:
        length = limit + 1 if framing == "declared" else 1
        headers.append((b"content-length", str(length).encode()))
    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": headers,
    }
    chunks = iter((b"x" * limit, b"x"))
    reads = 0
    messages: list[Message] = []

    async def receive() -> Message:
        nonlocal reads
        reads += 1
        return {"type": "http.request", "body": next(chunks), "more_body": True}

    async def send(message: Message) -> None:
        messages.append(message)

    asyncio.run(create_app(settings)(scope, receive, send))
    assert reads == (0 if framing == "declared" else 2)
    assert messages[0]["status"] == 413
    assert json.loads(messages[1]["body"]) == {"detail": f"{error} request too large."}


def test_system_routes_use_agent_and_audit_admin_requests(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    info = {
        "distro": None,
        "kernel": None,
        "uptime_seconds": None,
        "load": [0.1, 0.2, 0.3],
        "memory": None,
        "disk": None,
        "php_versions": ["8.3"],
        "version": "dev",
        "health": {
            "status": "degraded",
            "recovery_errors": [
                {"service": "nginx", "message": "Recovery is pending."}
            ],
        },
    }
    fake_agent.queue_result(info)
    fake_agent.queue_result({"service": "nginx", "status": "active"})
    fake_agent.queue_result({"service": "nginx", "restarted": True})
    fake_agent.queue_result(REBUILD_PLAN)
    fake_agent.queue_result({"exit_code": 10})
    started = {
        "started": True,
        "unit": "lpanel-update-manual.service",
        "attempt_id": UPDATE_ATTEMPT_ID,
    }
    fake_agent.queue_result(started)
    fake_agent.queue_error("conflict", "Configuration is busy.")

    async def exercise() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app, client=("192.0.2.1", 50000)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            assert (await api.get("system/info")).json() == info
            assert (await api.get("system/services/nginx")).json()["status"] == "active"
            assert (await api.post("system/services/nginx/restart")).json()["restarted"]
            assert (
                await api.post("system/rebuild", json={"accounts": []})
            ).status_code == 422
            body = b'{"dry_run":true}'
            rebuilt = await api.post(
                "system/rebuild",
                content=body.ljust(REBUILD_BODY_LIMIT, b" "),
                headers={"content-type": "application/json"},
            )
            assert rebuilt.json() == REBUILD_PLAN
            assert rebuilt.headers["cache-control"] == "no-store"
            assert (await api.post("updates/check")).json() == {"exit_code": 10}
            applied = await api.post("updates/apply")
            assert applied.status_code == 202
            assert applied.json() == started
            failure = await api.post("system/rebuild")
            assert failure.status_code == 409
            assert failure.json()["code"] == "conflict"

    asyncio.run(exercise())
    state = {
        "accounts": [
            {"user": "activeuser", "suspended": False},
            {"user": "pauseduser", "suspended": True},
        ],
        "sites": [
            {
                "user": "pauseduser",
                "domain": "example.test",
                "php": "8.3",
                "aliases": ["www.example.test"],
            }
        ],
    }
    assert [(call["op"], call["params"]) for call in fake_agent.calls[:-1]] == [
        ("system.info", {}),
        ("service.status", {"service": "nginx"}),
        ("service.restart", {"service": "nginx"}),
        ("system.rebuild", {**state, "dry_run": True}),
        ("update.check", {}),
        ("update.apply", {}),
    ]
    apply = fake_agent.calls[-1]
    assert apply["op"] == "system.rebuild"
    assert rebuild_apply_params(apply) == {**state, "dry_run": False}
    with Session(create_db_engine(settings.db_url)) as db:
        assert db.get(RebuildDispatch, 1) is None
        records = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(row.action, row.target, row.details) for row in records] == [
            ("service.restart", "nginx", {}),
            ("system.rebuild", "system", {"dry_run": True}),
            ("update.check", "panel", {}),
            ("update.apply", "panel", {}),
            ("system.rebuild", "system", {"dry_run": False}),
        ]
        assert all(row.user_id == 1 and row.ip == "192.0.2.1" for row in records)


def test_large_rebuild_sends_complete_session(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.execute(
            insert(Site),
            [
                {
                    "account_id": 2,
                    "domain": f"site{index}.example.test",
                    "php_version": "8.3",
                    "aliases": [
                        f"{label * 60}.{'x' * 60}.site{index}.example.test"
                        for label in "abcdef"
                    ],
                }
                for index in range(1200)
            ],
        )
    session_id = "a" * 32
    fake_agent.queue_result({"session_id": session_id})
    fake_agent.queue_result({"next_index": 1})
    fake_agent.queue_result({"next_index": 2})
    fake_agent.queue_result(REBUILD_PLAN)

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            assert (await api.post("/api/admin/system/rebuild")).json() == REBUILD_PLAN

    asyncio.run(exercise())
    begin, first, second, apply = fake_agent.calls
    assert (begin["op"], begin["params"]) == ("system.rebuild_begin", {"chunks": 2})
    for index, call in enumerate([first, second]):
        assert call["op"] == "system.rebuild_append"
        assert call["params"]["session_id"] == session_id
        assert call["params"]["index"] == index
    assert (apply["op"], rebuild_apply_params(apply)) == (
        "system.rebuild",
        {"session_id": session_id, "dry_run": False},
    )
    accounts = [
        entry for chunk in [first, second] for entry in chunk["params"]["accounts"]
    ]
    sites = [entry for chunk in [first, second] for entry in chunk["params"]["sites"]]
    assert [entry["user"] for entry in accounts] == ["activeuser", "pauseduser"]
    assert [entry["domain"] for entry in sites] == [
        "example.test",
        *(f"site{index}.example.test" for index in range(1200)),
    ]


@pytest.mark.parametrize("first", ["cli_rebuild", "api_rebuild", "cli_delete"])
def test_rebuild_and_site_delete_exclude_each_other_across_entry_points(
    settings: Settings,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    first: str,
) -> None:
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path / "missing-config")
    monkeypatch.setattr(cli, "_prepare_db_access", lambda: None)
    monkeypatch.setenv("LPANEL_DB_URL", settings.db_url)
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(fake_agent.socket_path))
    fake_agent.queue_result(
        {"deleted": True} if first == "cli_delete" else REBUILD_PLAN
    )
    if first != "cli_delete":
        fake_agent.queue_result({"deleted": True})
    fake_agent.queue_result(REBUILD_PLAN)

    async def exercise() -> None:
        entered_rpc = asyncio.Event()
        release_rpc = asyncio.Event()
        handle_connection = fake_agent._handle_connection

        async def pause_rpc(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            entered_rpc.set()
            await release_rpc.wait()
            await handle_connection(reader, writer)

        monkeypatch.setattr(fake_agent, "_handle_connection", pause_rpc)
        runner = CliRunner()
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):

            async def start_operation() -> None:
                if first == "api_rebuild":
                    result = await api.post("system/rebuild")
                    assert result.status_code == 200, result.text
                else:
                    args = (
                        ["site", "delete", "1"]
                        if first == "cli_delete"
                        else ["rebuild"]
                    )
                    result_cli = await asyncio.to_thread(runner.invoke, cli.app, args)
                    assert result_cli.exit_code == 0, result_cli.output

            running = asyncio.create_task(start_operation())
            try:
                await asyncio.wait_for(entered_rpc.wait(), timeout=5)
                async with asyncio.timeout(5):
                    if first == "api_rebuild":
                        refusal = await asyncio.to_thread(
                            runner.invoke, cli.app, ["site", "delete", "1"]
                        )
                        assert refusal.exit_code == 1, refusal.output
                        assert "in progress" in refusal.stderr
                    else:
                        response = (
                            await api.post("system/rebuild")
                            if first == "cli_delete"
                            else await api.delete("sites/1")
                        )
                        assert response.status_code == 409, response.text
                        assert "in progress" in response.text
            finally:
                release_rpc.set()
                await running

            if first != "cli_delete":
                assert (await api.delete("sites/1")).status_code == 204
            assert (await api.post("system/rebuild")).status_code == 200

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == (
        ["site.delete", "system.rebuild"]
        if first == "cli_delete"
        else ["system.rebuild", "site.delete", "system.rebuild"]
    )
    assert fake_agent.calls[-1]["params"]["sites"] == []


def test_rebuild_refuses_to_restore_a_site_with_an_unconfirmed_delete(
    settings: Settings, fake_agent: FakeAgent
) -> None:
    fake_agent.queue_response(b"")

    async def exercise() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api,
        ):
            assert (await api.delete("sites/1")).status_code == 503
            response = await api.post("system/rebuild")
            assert response.status_code == 409, response.text
            assert "reconcile pending site operations" in response.text

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["site.delete"]


def test_lost_rebuild_reply_blocks_mutations_until_its_dispatch_deadline(
    settings: Settings, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1
    monkeypatch.setattr(hosted_config, "monotonic_ns", lambda: now)
    fake_agent.queue_response(b"")
    fake_agent.queue_result({"deleted": True})

    async def exercise() -> None:
        nonlocal now
        async with fake_agent.serve():
            async with AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as api:
                assert (await api.post("system/rebuild")).status_code == 503
            with Session(create_db_engine(settings.db_url)) as db:
                deadline = db.get_one(RebuildDispatch, 1).deadline_ns
            assert fake_agent.calls[0]["params"]["dispatch_deadline_ns"] == deadline
            async with AsyncClient(
                transport=ASGITransport(app=create_app(settings)),
                base_url=f"https://{settings.admin_domain}/api/admin/",
                cookies=ADMIN_COOKIES,
                headers=ADMIN_HEADERS,
            ) as peer:
                response = await peer.delete("sites/1")
                assert response.status_code == 409, response.text
                assert "may still be applying" in response.text
                now = deadline
                assert (await peer.delete("sites/1")).status_code == 204

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "system.rebuild",
        "site.delete",
    ]


def test_updates_reads_published_status_and_installed_version(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    status_file = tmp_path / "update-status.json"
    manual_file = tmp_path / "manual-update-status.json"
    monkeypatch.setattr(system, "UPDATE_STATUS_FILE", status_file)
    monkeypatch.setattr(system, "MANUAL_UPDATE_STATUS_FILE", manual_file)
    monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
    monkeypatch.setattr("sys.prefix", str(tmp_path / "venv"))
    (tmp_path / "VERSION").write_text("1.5.0-beta.1\n", encoding="utf-8")
    status = {
        "state": "available",
        "message": "An update is available",
        "current": "1.4.0",
        "latest": "1.5.0-beta.2",
        "channel": "beta",
        "auto_update": False,
        "checked_at": "2026-12-01T12:00:00Z",
    }
    path = "/api/admin/updates"
    with TestClient(
        create_app(settings), base_url=f"https://{settings.admin_domain}"
    ) as api:
        api.cookies.update(ADMIN_COOKIES)
        assert api.get(path).json() == {
            "current_version": "1.5.0-beta.1",
            "status": None,
            "manual_status": None,
        }
        status_file.write_text(json.dumps(status), encoding="utf-8")
        manual_status = {
            **status,
            "state": "updated",
            "current": "1.5.0-beta.1",
            "latest": "1.5.0-beta.1",
            "attempt_id": UPDATE_ATTEMPT_ID,
        }
        manual_file.write_text(json.dumps(manual_status), encoding="utf-8")
        manual_file.chmod(0o644)
        response = api.get(path)
        assert response.json() == {
            "current_version": api.get("/api/health").json()["version"],
            "status": status,
            "manual_status": manual_status,
        }
        for state in ("rolled_back", "rollback_failed"):
            rollback = manual_status | {"state": state}
            manual_file.write_text(json.dumps(rollback), encoding="utf-8")
            assert api.get(path).json()["manual_status"] == rollback
        manual_file.chmod(0o664)
        assert api.get(path).json()["manual_status"] is None
        manual_file.chmod(0o644)
        monkeypatch.setattr(system, "_UPDATER_UID", os.getuid() + 1)
        assert api.get(path).json()["manual_status"] is None
        monkeypatch.setattr(system, "_UPDATER_UID", os.getuid())
        for extra in [{"attempt_id": ""}, {"state": "updating"}]:
            manual_file.write_text(json.dumps(manual_status | extra), encoding="utf-8")
            assert api.get(path).json()["manual_status"] is None
        status_file.write_text("{", encoding="utf-8")
        assert api.get(path).json()["status"] is None
        status_file.unlink()
        status_file.mkdir()
        assert api.get(path).json()["status"] is None
        status_file.rmdir()
        os.mkfifo(status_file)
        assert api.get(path).json()["status"] is None
        status_file.unlink()
        target = tmp_path / "other.json"
        target.write_text(json.dumps(status), encoding="utf-8")
        status_file.symlink_to(target)
        assert api.get(path).json()["status"] is None
