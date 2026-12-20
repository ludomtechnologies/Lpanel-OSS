import asyncio
from base64 import b64encode
from collections.abc import AsyncIterator
from datetime import UTC, timedelta
from pathlib import Path
from threading import BoundedSemaphore, Event

import pyotp
import pytest
import test_client_api
from argon2 import PasswordHasher
from conftest import AgentReply, FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient
from pytest import MonkeyPatch
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.types import Receive, Scope, Send
from test_client_api import ORIGIN, headers

from lpanel.main import create_app
from lpanel.models import Account, AuditLog, Site, User, WebdavLogin
from lpanel.routers import webdav as dav_router
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.routers.webdav import WRITE, XML_LIMIT
from lpanel.services import auth, client_budgets, two_factor_policy, webdav, webdav_auth

app = test_client_api.app
PANEL = "/api/client/accounts/2/webdav"
HOST = "https://bob.example.test"
PATH = f"{webdav.PREFIX}share/"
PASSWORD = "a-distinct-webdav-password"
CREATE = {"site_id": 2, "name": "share", "read_only": True, "password": PASSWORD}


def set_up(app: FastAPI) -> None:
    with Session(app.state.db) as db, db.begin():
        site = db.get(Site, 2)
        assert site is not None
        site.ssl_enabled = True


def credentials(password: str = PASSWORD, *, name: str = "share") -> dict[str, str]:
    encoded = b64encode(f"{name}:{password}".encode()).decode()
    return {
        "Authorization": f"Basic {encoded}",
        "X-Lpanel-WebDAV": "1",
        "X-Real-IP": "192.0.2.123",
    }


def write_credentials(app: FastAPI) -> dict[str, str]:
    client = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    share = client.get(PANEL).json()["logins"][0]
    return {**credentials(), CSRF_HEADER: share["csrf_token"]}


def ingress(app: FastAPI) -> ASGITransport:
    socket = Path("/run/lpanel-api/proxy.sock")
    served = create_app(
        app.state.settings.model_copy(update={"api_proxy_socket": socket})
    )

    async def proxy(scope: Scope, receive: Receive, send: Send) -> None:
        unix_scope = {**scope, "server": (str(socket), None), "client": None}
        await served(unix_scope, receive, send)

    return ASGITransport(app=proxy)


def test_webdav_management_checks_ownership_csrf_and_tls(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers("alice"))
    bob = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    assert alice.get(PANEL).status_code == 404
    assert alice.post(PANEL, json=CREATE).status_code == 404
    assert alice.put(f"{PANEL}/share", json={"read_only": False}).status_code == 404
    assert alice.delete(f"{PANEL}/share").status_code == 404
    assert alice.post("/api/client/accounts/1/webdav", json=CREATE).status_code == 404
    assert bob.get(PANEL).json()["sites"] == []
    assert bob.post(PANEL, json=CREATE).status_code == 409
    no_csrf = headers("bob")
    del no_csrf[CSRF_HEADER]
    unprotected = TestClient(app, base_url=ORIGIN, headers=no_csrf)
    assert unprotected.post(PANEL, json=CREATE).status_code == 403
    assert not fake_agent.calls


def test_webdav_native_credentials_respect_required_enrollment(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    set_up(app)
    now = auth.utcnow()
    deadline = now + timedelta(minutes=1)
    monkeypatch.setattr(auth, "utcnow", lambda: now)
    panel_password = "separate-panel-password"
    with Session(app.state.db) as db, db.begin():
        owner = db.get(User, 2)
        assert owner is not None
        owner.password_hash = auth.password_hasher.hash(panel_password)
        two_factor_policy.save_policy(
            db,
            two_factor_policy.PolicyInput(
                require_admins=False, require_clients=True, grace_days=1
            ),
            deadline - timedelta(days=1),
        )

    async def scenario() -> None:
        nonlocal now
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
            AsyncClient(transport=ingress(app), base_url=HOST) as dav,
        ):
            fake_agent.queue_result({"enabled": True})
            fake_agent.queue_result({})
            assert (await panel.post(PANEL, json=CREATE)).status_code == 201
            assert (await dav.options(PATH, headers=credentials())).status_code == 200

            now = deadline
            assert (await panel.get(PANEL)).status_code == 401
            assert (await dav.options(PATH, headers=credentials())).status_code == 401

            factor = "/api/auth/two-factor"
            setup = await panel.post(
                f"{factor}/setup", json={"password": panel_password}
            )
            assert setup.status_code == 200, setup.text
            code = pyotp.TOTP(setup.json()["secret"]).at(now.replace(tzinfo=UTC))
            confirmed = await panel.post(f"{factor}/confirm", json={"code": code})
            assert confirmed.status_code == 200, confirmed.text
            assert (await dav.options(PATH, headers=credentials())).status_code == 200

    asyncio.run(scenario())


def test_webdav_login_lifecycle_and_audit(app: FastAPI, fake_agent: FakeAgent) -> None:
    set_up(app)
    new_password = "a-rotated-webdav-password"

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
            AsyncClient(transport=ingress(app), base_url=HOST) as dav,
        ):
            assert (await panel.get(PANEL)).json()["sites"] == [
                {"id": 2, "domain": "bob.example.test"}
            ]
            fake_agent.queue_error("config_test_failed", "nginx rejected the config")
            assert (await panel.post(PANEL, json=CREATE)).status_code != 201
            assert (await panel.get(PANEL)).json()["logins"] == []

            fake_agent.queue_result({"enabled": True})
            fake_agent.queue_result({})
            created = await panel.post(PANEL, json=CREATE)
            assert created.status_code == 201, created.text
            assert created.json() == {
                "name": "share",
                "site_id": 2,
                "url": HOST + PATH,
                "directory": ".lpanel-webdav-share",
                "read_only": True,
                "available": True,
                "csrf_token": None,
            }
            assert (await panel.post(PANEL, json=CREATE)).status_code == 409
            assert (await dav.options(PATH, headers=credentials())).headers[
                "allow"
            ] == "OPTIONS, PROPFIND, GET, HEAD"
            assert (
                await dav.put(PATH + "file", headers=credentials(), content=b"new")
            ).status_code == 403
            fake_agent.queue_result({"drained": True})
            updated = await panel.put(
                f"{PANEL}/share", json={"read_only": False, "password": new_password}
            )
            assert updated.status_code == 200 and updated.json()["read_only"] is False
            token = updated.json()["csrf_token"]
            assert updated.headers["cache-control"] == "no-store"
            assert len(token) == 64
            listed = await panel.get(PANEL)
            assert listed.headers["cache-control"] == "no-store"
            assert listed.json()["logins"][0]["csrf_token"] == token
            assert (await dav.options(PATH, headers=credentials())).status_code == 401
            assert (
                "PUT"
                in (await dav.options(PATH, headers=credentials(new_password))).headers[
                    "allow"
                ]
            )
            with Session(app.state.db) as db:
                saved = db.get(WebdavLogin, (2, "share"))
                assert saved is not None
                assert saved.password_hash.startswith("$argon2id$")
                assert auth.password_hasher.verify(saved.password_hash, new_password)
            fake_agent.queue_result({"drained": True})
            rotated = await panel.put(
                f"{PANEL}/share", json={"read_only": False, "password": PASSWORD}
            )
            assert rotated.json()["csrf_token"] != token
            assert (
                await dav.put(
                    PATH + "file",
                    headers={**credentials(), CSRF_HEADER: token},
                    content=b"old token",
                )
            ).status_code == 403
            fake_agent.queue_result({"drained": True})
            assert (await panel.delete(f"{PANEL}/share")).status_code == 204
            assert (await dav.options(PATH, headers=credentials())).status_code == 401

    asyncio.run(scenario())
    prepare = fake_agent.calls[1]["params"]
    assert prepare["user"] == "bob" and prepare["domain"] == "bob.example.test"
    assert isinstance(prepare["dispatch_deadline_ns"], int)
    assert fake_agent.calls[2]["params"] == {
        "action": "dav_provision",
        "user": "bob",
        "webdav": {"name": "share", "read_only": False},
    }
    with Session(app.state.db) as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action.like("webdav.%"))
        ).all()
        assert [row.action for row in rows] == [
            "webdav.create_requested",
            "webdav.create_requested",
            "webdav.create",
            "webdav.update",
            "webdav.update",
            "webdav.delete",
        ]
        assert all(
            row.user_id == 2 and row.details == {"login": "share"} for row in rows
        )


def seed_login(app: FastAPI) -> None:
    set_up(app)
    with Session(app.state.db) as db, db.begin():
        db.add(
            WebdavLogin(
                site_id=2,
                account_id=2,
                name="share",
                read_only=False,
                password_hash=auth.password_hasher.hash(PASSWORD),
            )
        )


def test_native_write_requires_one_explicit_token_for_every_method(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    seed_login(app)
    token = write_credentials(app)[CSRF_HEADER]

    async def scenario() -> None:
        async with AsyncClient(transport=ingress(app), base_url=HOST) as dav:
            for method in WRITE:
                for supplied in (
                    [],
                    [(CSRF_HEADER, "0" * 64)],
                    [(CSRF_HEADER, token), (CSRF_HEADER, token)],
                ):
                    response = await dav.request(
                        method,
                        PATH + "source",
                        headers=[*credentials().items(), *supplied],
                    )
                    assert response.status_code == 403, (method, response)

    asyncio.run(scenario())
    assert not fake_agent.calls
    with Session(app.state.db) as db:
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action.like("webdav.%"))) is None
        )


def test_upload_admission_precedes_body_and_accepts_authorized_chunked_uploads(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    seed_login(app)
    slots = BoundedSemaphore(1)
    monkeypatch.setattr(dav_router, "REQUEST_SLOTS", slots)
    monkeypatch.setattr(dav_router.files, "TRANSFER_LIMIT", 4)
    write_headers = write_credentials(app)

    async def unread() -> AsyncIterator[bytes]:
        pytest.fail("WebDAV read a rejected upload's body")
        yield b""

    async def chunks() -> AsyncIterator[bytes]:
        yield b"ab"
        yield b"cd"

    async def oversized() -> AsyncIterator[bytes]:
        yield b"1234"
        yield b"5"

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ingress(app), base_url=HOST) as dav,
        ):
            for auth_headers, status in (
                (credentials("wrong-webdav-password"), 401),
                (credentials(), 403),
            ):
                response = await dav.put(
                    PATH + "file", headers=auth_headers, content=unread()
                )
                assert response.status_code == status
            with slots:
                response = await dav.put(
                    PATH + "file", headers=write_headers, content=unread()
                )
                assert response.status_code == 503
            response = await dav.put(
                PATH + "file", headers=write_headers, content=oversized()
            )
            assert response.status_code == 413
            assert not fake_agent.calls
            fake_agent.queue_result({"created": True})
            response = await dav.put(
                PATH + "file", headers=write_headers, content=chunks()
            )
            assert response.status_code == 201

    asyncio.run(scenario())
    assert fake_agent.calls[0]["params"]["size"] == 4
    assert b"\x01abcd\x01" in fake_agent.file_transfers


def test_failed_passwords_throttle_the_source_without_locking_the_share(
    app: FastAPI, monkeypatch: MonkeyPatch
) -> None:
    seed_login(app)
    monkeypatch.setattr(auth, "ATTEMPT_LIMIT", 3)

    async def scenario() -> None:
        async with AsyncClient(transport=ingress(app), base_url=HOST) as dav:
            wrong = credentials("wrong-webdav-password")
            for _ in range(3):
                assert (await dav.options(PATH, headers=wrong)).status_code == 401
            assert (await dav.options(PATH, headers=wrong)).status_code == 429
            assert (await dav.options(PATH, headers=credentials())).status_code == 429
            other_source = {**credentials(), "X-Real-IP": "198.51.100.66"}
            assert (await dav.options(PATH, headers=other_source)).status_code == 200

    asyncio.run(scenario())


def test_webdav_auth_load_leaves_capacity_for_fresh_panel_sign_in(
    app: FastAPI, monkeypatch: MonkeyPatch
) -> None:
    seed_login(app)
    with Session(app.state.db) as db, db.begin():
        db.get_one(User, 1).email_verified_at = auth.utcnow()

    active = {
        "wrong-webdav-password-1": Event(),
        "wrong-webdav-password-2": Event(),
    }
    release = Event()
    verify = auth.password_hasher.verify

    def hold_webdav(_hasher: PasswordHasher, digest: str, password: str) -> bool:
        if password in active:
            active[password].set()
            assert release.wait(30), "WebDAV verification was not released"
        return verify(digest, password)

    monkeypatch.setattr(PasswordHasher, "verify", hold_webdav)

    async def scenario() -> None:
        async with (
            AsyncClient(transport=ingress(app), base_url=HOST) as dav,
            AsyncClient(transport=ASGITransport(app=app), base_url=ORIGIN) as panel,
        ):
            csrf = (await panel.get("/api/auth/csrf")).json()["csrf_token"]
            pending = [
                asyncio.create_task(dav.options(PATH, headers=credentials(password)))
                for password in active
            ]
            try:
                for started in active.values():
                    assert await asyncio.to_thread(started.wait, 5)
                login = asyncio.create_task(
                    panel.post(
                        "/api/auth/login",
                        headers={CSRF_HEADER: csrf},
                        json={
                            "identifier": "alice@example.test",
                            "password": test_client_api.PASSWORD,
                        },
                    )
                )
                async with asyncio.timeout(10):
                    for _ in range(10):
                        response = await dav.options(PATH, headers=credentials())
                        assert response.status_code == 429
                    assert (await login).status_code == 200
                assert all(not attempt.done() for attempt in pending)
            finally:
                release.set()
                assert [
                    reply.status_code for reply in await asyncio.gather(*pending)
                ] == [401, 401]

    asyncio.run(scenario())


def test_webdav_cache_expires_and_is_invalidated_on_rotation(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    seed_login(app)
    calls: list[str] = []
    verify = auth.password_hasher.verify
    now = 100.0
    monkeypatch.setattr(webdav_auth, "monotonic", lambda: now)
    monkeypatch.setattr(webdav_auth, "account_budget", webdav_auth.Budget(120, 10))
    monkeypatch.setattr(webdav_auth, "source_budget", webdav_auth.Budget(240, 20))

    def count(_hasher: PasswordHasher, digest: str, password: str) -> bool:
        calls.append(password)
        return verify(digest, password)

    monkeypatch.setattr(PasswordHasher, "verify", count)
    rotated = "a-rotated-webdav-password"
    with Session(app.state.db) as db:
        old_epoch = db.get_one(WebdavLogin, (2, "share")).password_hash
    old_proof = webdav_auth.proof(2, 2, "share", old_epoch, PASSWORD)

    async def scenario() -> None:
        nonlocal now
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ingress(app), base_url=HOST) as dav,
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
        ):
            for _ in range(10):
                assert (
                    await dav.options(PATH, headers=credentials())
                ).status_code == 200
            assert calls == [PASSWORD]
            now += webdav_auth.CACHE_TTL + 1
            assert (await dav.options(PATH, headers=credentials())).status_code == 200
            assert calls == [PASSWORD, PASSWORD]
            assert webdav_auth.cached(old_proof)

            fake_agent.queue_result({"drained": True})
            response = await panel.put(
                f"{PANEL}/share", json={"read_only": False, "password": rotated}
            )
            assert response.status_code == 200
            assert not webdav_auth.cached(old_proof)
            assert (await dav.options(PATH, headers=credentials())).status_code == 401
            for _ in range(10):
                assert (
                    await dav.options(PATH, headers=credentials(rotated))
                ).status_code == 200
            assert calls == [PASSWORD, PASSWORD, PASSWORD, rotated]

    asyncio.run(scenario())


@pytest.mark.parametrize("limited_by", ["account", "source"])
def test_webdav_budgets_include_cache_hits_and_failed_credentials(
    app: FastAPI, monkeypatch: MonkeyPatch, limited_by: str
) -> None:
    seed_login(app)
    monkeypatch.setattr(webdav_auth, "monotonic", lambda: 100.0)
    monkeypatch.setattr(webdav_auth, "account_budget", webdav_auth.Budget(10, 1))
    monkeypatch.setattr(webdav_auth, "source_budget", webdav_auth.Budget(10, 1))
    monkeypatch.setattr(webdav_auth, f"{limited_by}_budget", webdav_auth.Budget(3, 1))

    async def scenario() -> None:
        async with AsyncClient(transport=ingress(app), base_url=HOST) as dav:
            for index, (password, expected) in enumerate(
                [(PASSWORD, 200), (PASSWORD, 200), ("wrong-webdav-password", 401)]
            ):
                ip = (
                    f"198.51.100.{index + 1}"
                    if limited_by == "account"
                    else "192.0.2.123"
                )
                response = await dav.options(
                    PATH, headers={**credentials(password), "X-Real-IP": ip}
                )
                assert response.status_code == expected
            response = await dav.options(PATH, headers=credentials())
            assert response.status_code == 429
            assert response.headers["retry-after"] == "1"
            if limited_by == "source":
                assert (
                    await dav.options(
                        PATH, headers={**credentials(), "X-Real-IP": "198.51.100.1"}
                    )
                ).status_code == 200

    asyncio.run(scenario())


def test_dav_mount_lists_reads_and_mutates_through_the_scoped_worker(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    seed_login(app)
    write_headers = write_credentials(app)
    root = {"name": "", "kind": "directory", "modified": 1735689600, "size": 0}
    entry = {**root, "name": "café#.txt", "kind": "file", "size": 4}
    encoded = "caf%C3%A9%23.txt"

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ingress(app), base_url=HOST, headers=write_headers
            ) as dav,
        ):
            assert (await dav.options(PATH)).headers["dav"] == "1"
            fake_agent.queue_result(root)
            fake_agent.queue_result(
                {
                    "entries": [entry, {**entry, "kind": "symlink", "name": "outside"}],
                    "next": None,
                }
            )
            result = await dav.request(
                "PROPFIND",
                PATH,
                headers={"Depth": "1"},
                content=(
                    '<?xml version="1.0" encoding="utf-16"?>'
                    '<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/>'
                    "<D:unknown/></D:prop></D:propfind>"
                ).encode("utf-16"),
            )
            assert result.status_code == 207, result.text
            assert PATH + encoded in result.text
            assert "404 Not Found" in result.text and "outside" not in result.text
            assert "collection" in result.text

            fake_agent.queue_result(entry)
            head = await dav.head(PATH + encoded)
            assert head.status_code == 200 and head.headers["content-length"] == "4"
            fake_agent.queue_result(entry)
            fake_agent.queue_result({"data": "ZGF0YQ=="})
            result = await dav.get(PATH + encoded)
            assert result.content == b"data" and result.headers[
                "content-disposition"
            ].startswith("attachment")
            assert result.headers["cache-control"] == "no-store"

            fake_agent.queue_result({"created": True})
            assert (await dav.put(PATH + "new", content=b"data")).status_code == 201
            fake_agent.queue_result({"created": False})
            assert (await dav.put(PATH + "new", content=b"new")).status_code == 204
            fake_agent.queue_error(
                "conflict", "destination already exists or directory is not empty"
            )
            assert (
                await dav.put(
                    PATH + "new", headers={"If-None-Match": "*"}, content=b"data"
                )
            ).status_code == 412
            fake_agent.queue_result({})
            assert (await dav.request("MKCOL", PATH + "folder")).status_code == 201

            for method, status in [("COPY", 201), ("MOVE", 204)]:
                fake_agent.queue_result(
                    {"name": "folder", "kind": "directory", "modified": 0, "size": 0}
                )
                fake_agent.queue_result({"created": status == 201})
                assert (
                    await dav.request(
                        method,
                        PATH + "source/",
                        headers={
                            "Destination": HOST + PATH + "folder/new",
                        },
                    )
                ).status_code == status
            fake_agent.queue_result({})
            assert (await dav.delete(PATH + "new")).status_code == 204

            fake_agent.queue_result(entry)
            patch = await dav.request(
                "PROPPATCH",
                PATH + encoded,
                content=(
                    '<D:propertyupdate xmlns:D="DAV:"><D:set>'
                    "<D:prop><D:getlastmodified>new</D:getlastmodified></D:prop>"
                    "</D:set></D:propertyupdate>"
                ),
            )
            assert patch.status_code == 207
            assert "403 Forbidden" in patch.text
            assert "cannot-modify-protected-property" in patch.text

    asyncio.run(scenario())
    assert all(call["params"]["user"] == "bob" for call in fake_agent.calls)
    assert all(
        call["params"]["webdav"] == {"name": "share", "read_only": False}
        for call in fake_agent.calls
    )
    assert fake_agent.calls[3]["params"]["path"] == "café#.txt"
    assert fake_agent.calls[1]["params"]["action"] == "dav_browse"
    assert b"\x01data\x01" in fake_agent.file_transfers
    with Session(app.state.db) as db:
        actions = db.scalars(
            select(AuditLog.action)
            .where(AuditLog.action.like("webdav.%"))
            .order_by(AuditLog.id)
        ).all()
        assert actions == [
            "webdav.put",
            "webdav.put",
            "webdav.put",
            "webdav.mkcol",
            "webdav.copy",
            "webdav.move",
            "webdav.file_delete",
        ]


def test_webdav_blocks_proxy_bypass_browser_escapes_and_inactive_account(
    app: FastAPI, fake_agent: FakeAgent
) -> None:
    seed_login(app)
    write_headers = write_credentials(app)

    async def scenario() -> None:
        async with (
            AsyncClient(
                transport=ASGITransport(app=app), base_url=HOST, headers=credentials()
            ) as direct,
            AsyncClient(
                transport=ingress(app), base_url=HOST, headers=write_headers
            ) as dav,
        ):
            assert (await direct.options(PATH)).status_code == 404
            assert (await dav.get("/api/health")).status_code == 404
            assert (
                await dav.options(PATH, headers={"X-Lpanel-WebDAV": "0"})
            ).status_code == 404
            assert (
                await dav.options("https://other.example.test" + PATH)
            ).status_code == 401
            assert (
                await dav.put(PATH + "file", headers={"Origin": HOST}, content=b"")
            ).status_code == 403
            assert (
                await dav.put(
                    PATH + "file",
                    headers={"Content-Range": "bytes 0-2/12"},
                    content=b"abc",
                )
            ).status_code == 400
            assert (
                await dav.get(PATH + "file", headers={"Sec-Fetch-Site": "same-origin"})
            ).status_code == 403
            for unsafe in (
                "%2e%2e/outside",
                "a%2fb",
                "bad%00",
                "back%5Cslash",
                "dir//file",
                "%FF",
                ".lpanel-files-stage",
            ):
                assert (await dav.get(PATH + unsafe)).status_code == 400
            assert (await dav.delete(PATH)).status_code == 403
            for outside in (
                "https://outside.example.test" + PATH + "dest",
                HOST + webdav.PREFIX + "other/dest",
                "http://bob.example.test" + PATH + "dest",
            ):
                assert (
                    await dav.request(
                        "MOVE", PATH + "file", headers={"Destination": outside}
                    )
                ).status_code == 403
            assert (await dav.request("PROPFIND", PATH)).status_code == 403
            assert (
                await dav.request(
                    "PROPFIND",
                    PATH,
                    headers={"Depth": "0"},
                    content=b" " * (XML_LIMIT + 1),
                )
            ).status_code == 413
            xml = '<!DOCTYPE D [<!ENTITY x SYSTEM "file:///secret">]><D/>'
            for encoding in ("utf-8", "utf-16", "utf-16-le"):
                assert (
                    await dav.request(
                        "PROPFIND",
                        PATH,
                        headers={"Depth": "0"},
                        content=xml.encode(encoding),
                    )
                ).status_code == 400
            with Session(app.state.db) as db, db.begin():
                account = db.get(Account, 2)
                assert account is not None
                account.status = "suspended"
            assert (await dav.options(PATH)).status_code == 401

    asyncio.run(scenario())
    assert not fake_agent.calls


@pytest.mark.parametrize("operation", ["delete", "rotate", "suspend"])
def test_mount_admits_parallel_reads_and_drains_for_revocation(
    app: FastAPI, fake_agent: FakeAgent, operation: str
) -> None:
    seed_login(app)

    async def scenario() -> None:
        started = asyncio.Event()
        release = asyncio.Event()
        entry = {"name": "file", "kind": "file", "modified": 0, "size": 1}

        async def held_reply() -> AgentReply:
            started.set()
            await release.wait()
            return {"ok": True, "result": entry}

        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ingress(app), base_url=HOST, headers=credentials()
            ) as dav,
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url="https://admin.example.test"
                if operation == "suspend"
                else ORIGIN,
                headers=headers("admin" if operation == "suspend" else "bob"),
            ) as panel,
        ):
            fake_agent.queue_response(held_reply())
            pending = asyncio.create_task(dav.head(PATH + "file"))
            try:
                await asyncio.wait_for(started.wait(), timeout=3)
                assert (await dav.options(PATH)).status_code == 200
                if operation == "suspend":
                    fake_agent.queue_result({"user": "bob", "suspended": True})
                    revoke = panel.post("/api/admin/accounts/2/suspend")
                elif operation == "rotate":
                    fake_agent.queue_result({"drained": True})
                    revoke = panel.put(
                        f"{PANEL}/share",
                        json={"read_only": False, "password": "a-new-webdav-password"},
                    )
                else:
                    fake_agent.queue_result({"drained": True})
                    revoke = panel.delete(f"{PANEL}/share")
                revocation = asyncio.create_task(revoke)
                async with asyncio.timeout(5):
                    while (await dav.options(PATH)).status_code == 200:
                        await asyncio.sleep(0.01)
                assert (await dav.head(PATH + "another")).status_code == 409
                assert not revocation.done()
            finally:
                release.set()
                assert (await pending).status_code == 200
            assert (await asyncio.wait_for(revocation, timeout=5)).status_code == (
                204 if operation == "delete" else 200
            )
            assert (await dav.options(PATH)).status_code == 401
            if operation == "rotate":
                new_headers = credentials("a-new-webdav-password")
                assert (await dav.options(PATH, headers=new_headers)).status_code == 200

    asyncio.run(scenario())


@pytest.mark.parametrize("operation", ["delete", "rotate"])
def test_revocation_waits_for_the_agent_after_a_dispatched_write_times_out(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch, operation: str
) -> None:
    seed_login(app)
    write_headers = write_credentials(app)

    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        real_time = loop.time
        advance = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_time() + advance)
        dispatched = asyncio.Event()
        settled = asyncio.Event()
        drain_called = asyncio.Event()

        async def write_reply() -> AgentReply:
            dispatched.set()
            await settled.wait()
            return None

        async def drain_reply() -> AgentReply:
            drain_called.set()
            await settled.wait()
            return {"ok": True, "result": {"drained": True}}

        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ingress(app), base_url=HOST, headers=write_headers
            ) as dav,
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
        ):
            fake_agent.queue_response(write_reply())
            pending = asyncio.create_task(dav.put(PATH + "file", content=b"new"))
            await asyncio.wait_for(dispatched.wait(), timeout=10)
            assert fake_agent.file_transfers == [b"\x01new\x01"]
            advance = dav_router.REQUEST_TIMEOUT + 1
            assert (await asyncio.wait_for(pending, timeout=10)).status_code == 504
            assert not settled.is_set()
            fake_agent.queue_response(drain_reply())
            if operation == "rotate":
                revoke = panel.put(
                    f"{PANEL}/share",
                    json={"read_only": False, "password": "a-new-webdav-password"},
                )
            else:
                revoke = panel.delete(f"{PANEL}/share")
            revocation = asyncio.create_task(revoke)
            try:
                await asyncio.wait_for(drain_called.wait(), timeout=3)
                assert fake_agent.calls[-1]["op"] == "files.drain"
                assert fake_agent.calls[-1]["params"] == {"user": "bob"}
                assert (await dav.options(PATH)).status_code == 409
                assert not revocation.done()
            finally:
                settled.set()
                result = await asyncio.wait_for(revocation, timeout=5)
            assert result.status_code == (204 if operation == "delete" else 200)
            assert (await dav.options(PATH)).status_code == 401

    asyncio.run(scenario())


@pytest.mark.parametrize("confirmation", [False, 1])
def test_revocation_requires_affirmative_drain_confirmation(
    app: FastAPI, fake_agent: FakeAgent, confirmation: bool | int
) -> None:
    seed_login(app)

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ASGITransport(app=app),
                base_url=ORIGIN,
                headers=headers("bob"),
            ) as panel,
            AsyncClient(
                transport=ingress(app), base_url=HOST, headers=credentials()
            ) as dav,
        ):
            fake_agent.queue_result({"drained": confirmation})
            assert (await panel.delete(f"{PANEL}/share")).status_code == 502
            assert (await dav.options(PATH)).status_code == 200

    asyncio.run(scenario())


def test_slow_propfind_admission_is_shared_across_an_accounts_sites(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    seed_login(app)
    digest = auth.password_hasher.hash(PASSWORD)
    with Session(app.state.db) as db, db.begin():
        for site_id, account_id, domain, name in (
            (3, 2, "other-bob.example.test", "second"),
            (4, 1, "alice.example.test", "share"),
        ):
            db.add(
                Site(
                    id=site_id,
                    account_id=account_id,
                    domain=domain,
                    php_version="8.3",
                    ssl_enabled=True,
                )
            )
            db.flush()
            db.add(
                WebdavLogin(
                    site_id=site_id,
                    account_id=account_id,
                    name=name,
                    read_only=True,
                    password_hash=digest,
                )
            )
    monkeypatch.setattr(dav_router, "REQUEST_SLOTS", BoundedSemaphore(3))
    monkeypatch.setattr(dav_router, "XML_TIMEOUT", 15)
    other_url = "https://other-bob.example.test" + webdav.PREFIX + "second/"

    async def scenario() -> None:
        first = asyncio.Event()
        second = asyncio.Event()
        release = asyncio.Event()

        async def slow(started: asyncio.Event) -> AsyncIterator[bytes]:
            started.set()
            await release.wait()
            yield b"invalid XML"

        async def unread() -> AsyncIterator[bytes]:
            pytest.fail("WebDAV read the body after exhausting the account limit")
            yield b""

        async with AsyncClient(transport=ingress(app), base_url=HOST) as dav:
            pending = [
                asyncio.create_task(
                    dav.request(
                        "PROPFIND",
                        url,
                        headers={**credentials(name=name), "Depth": "0"},
                        content=slow(started),
                    )
                )
                for url, name, started in (
                    (PATH, "share", first),
                    (other_url, "second", second),
                )
            ]
            try:
                async with asyncio.timeout(5):
                    await first.wait()
                    await second.wait()
                    limited = await dav.request(
                        "PROPFIND",
                        PATH,
                        headers={**credentials(), "Depth": "0"},
                        content=unread(),
                    )
                    assert limited.status_code == 429
                    assert limited.headers["retry-after"] == "1"
                    alice = await dav.options(
                        "https://alice.example.test" + PATH, headers=credentials()
                    )
                    assert alice.status_code == 200
            finally:
                release.set()
                assert [
                    reply.status_code for reply in await asyncio.gather(*pending)
                ] == [400, 400]
            assert (await dav.options(PATH, headers=credentials())).status_code == 200

    asyncio.run(scenario())
    assert not fake_agent.calls


def test_dav_write_budget_caps_audited_dispatches(
    app: FastAPI, fake_agent: FakeAgent, monkeypatch: MonkeyPatch
) -> None:
    seed_login(app)
    write_headers = write_credentials(app)
    monkeypatch.setitem(client_budgets.LIMITS, "webdav_write", ((60, 1),))

    async def scenario() -> None:
        async with (
            fake_agent.serve(),
            AsyncClient(
                transport=ingress(app), base_url=HOST, headers=write_headers
            ) as dav,
        ):
            fake_agent.queue_error("not_found", "no such file")
            assert (await dav.delete(PATH + "missing")).status_code == 404
            limited = await dav.delete(PATH + "missing")
            assert limited.status_code == 429
            assert int(limited.headers["retry-after"]) > 0
            assert (await dav.options(PATH)).status_code == 200

    asyncio.run(scenario())
    assert len(fake_agent.calls) == 1
    with Session(app.state.db) as db:
        assert db.scalars(
            select(AuditLog.action).where(AuditLog.action == "webdav.file_delete")
        ).all() == ["webdav.file_delete"]
