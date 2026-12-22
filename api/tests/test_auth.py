import asyncio
import os
import socket
import stat
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from threading import Event, Lock, current_thread
from types import SimpleNamespace
from unittest.mock import Mock

import anyio.to_thread
import pytest
import uvicorn
from fastapi.testclient import TestClient
from httpx2 import ASGITransport, AsyncClient, AsyncHTTPTransport, Response
from pydantic import SecretStr
from sqlalchemy import event, select, update
from sqlalchemy.orm import Session
from starlette.types import Message, Scope

from lpanel import cli, middleware
from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate
from lpanel.main import create_app
from lpanel.middleware import AUTH_BODY_LIMIT, PMA_EXCHANGE_LIMIT, PMA_EXCHANGE_PATH
from lpanel.models import (
    AuditLog,
    AuthAttempt,
    EmailToken,
    LoginEvent,
    OutboxEmail,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, login_history
from lpanel.services.admin import create_admin

auth_audit_rows = select(AuditLog).where(AuditLog.action.startswith("auth."))


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    config = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        landing_domain="example.test",
        secret_key=SecretStr("test-key-for-email-token-delivery"),
    )
    migrate(config.db_url)
    create_admin(config.db_url, "Administrator", "admin@example.test", "admin-password")
    with Session(create_db_engine(config.db_url)) as db, db.begin():
        db.add(
            User(
                email="customer@example.test",
                password_hash=auth.password_hasher.hash("customer-password"),
                role="client",
                name="Customer",
                email_verified_at=auth.utcnow(),
            )
        )
    return config


def browser(settings: Settings, role: auth.Role, ip: str = "192.0.2.1") -> TestClient:
    domain = settings.admin_domain if role == "admin" else settings.panel_domain
    return TestClient(
        create_app(settings), base_url=f"https://{domain}", client=(ip, 50000)
    )


def csrf(client: TestClient) -> dict[str, str]:
    response = client.get("/api/auth/csrf")
    assert response.status_code == 200
    return {CSRF_HEADER: response.json()["csrf_token"]}


def login(
    client: TestClient, identifier: str, password: str, **headers: str
) -> Response:
    return client.post(
        "/api/auth/login",
        json={"identifier": identifier, "password": password},
        headers=csrf(client) | headers,
    )


def mail_token(settings: Settings, template: str) -> str:
    with Session(create_db_engine(settings.db_url)) as db:
        message = db.scalar(select(OutboxEmail).where(OutboxEmail.template == template))
        assert message is not None
        assert message.to == "customer@example.test"
        assert message.context["panel_url"] == f"https://{settings.panel_domain}"
        nonce = message.context["token_nonce"]
        assert isinstance(nonce, str)
        token = auth.email_token_for_delivery(
            settings.secret_key.get_secret_value(), nonce
        )
        assert token not in str(message.context)
        stored = db.scalar(
            select(EmailToken).where(EmailToken.token_hash == auth.token_hash(token))
        )
        assert stored is not None
        assert stored.used_at is None
        return token


@pytest.mark.parametrize("locale", ["en-GB", "fil", "es"])
def test_language_preference_and_default(settings: Settings, locale: str) -> None:
    with (
        browser(settings, "admin") as admin,
        browser(settings, "client") as client,
        TestClient(create_app(settings), base_url="https://example.test") as public,
    ):
        assert public.get("/api/public/site").json()["default_locale"] == "en"
        assert login(admin, "administrator", "admin-password").status_code == 200
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 200
        )
        assert client.get("/api/auth/me").json()["locale"] is None
        admin_settings = admin.get("/api/admin/settings").json()
        change = {"revision": admin_settings["revision"], "default_locale": locale}
        assert admin.put("/api/admin/settings", json=change).status_code == 403
        assert (
            client.put(
                "/api/admin/settings", json=change, headers=csrf(client)
            ).status_code
            == 403
        )
        assert (
            admin.put("/api/admin/settings", json=change, headers=csrf(admin)).json()[
                "default_locale"
            ]
            == locale
        )
        assert public.get("/api/public/site").json()["default_locale"] == locale

        path = "/api/auth/me/locale"
        assert client.put(path, json={"locale": "en"}).status_code == 403
        assert (
            client.put(path, json={"locale": "fr"}, headers=csrf(client)).status_code
            == 422
        )
        assert (
            client.put(
                path, json={"locale": "en", "user_id": 1}, headers=csrf(client)
            ).status_code
            == 422
        )
        assert (
            client.put(path, json={"locale": "en"}, headers=csrf(client)).json()[
                "locale"
            ]
            == "en"
        )
        assert admin.get("/api/admin/me").json()["locale"] is None
        assert client.get("/api/auth/me").json()["locale"] == "en"
        assert (
            admin.put(path, json={"locale": locale}, headers=csrf(admin)).json()[
                "locale"
            ]
            == locale
        )
        assert (
            client.put(path, json={"locale": None}, headers=csrf(client)).json()[
                "locale"
            ]
            is None
        )
        assert public.put(path, json={"locale": "en"}).status_code == 403

    with Session(create_db_engine(settings.db_url)) as db:
        entries = db.scalars(
            select(AuditLog)
            .where(AuditLog.action == "auth.locale.update")
            .order_by(AuditLog.id)
        ).all()
        assert [entry.details for entry in entries] == [
            {"locale": "en"},
            {"locale": locale},
            {"locale": None},
        ]


def test_locale_write_rejects_a_stale_client_session_after_account_switch(
    settings: Settings,
) -> None:
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.add(
            User(
                email="other@example.test",
                password_hash=auth.password_hasher.hash("other-password"),
                role="client",
                name="Other customer",
                email_verified_at=auth.utcnow(),
            )
        )

    with browser(settings, "client") as client:
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 200
        )
        first_session = client.get("/api/auth/me")
        assert first_session.status_code == 200
        first_token = first_session.headers[CSRF_HEADER]

        assert login(client, "other@example.test", "other-password").status_code == 200
        second_session = client.get("/api/auth/me")
        assert second_session.status_code == 200
        second_token = second_session.headers[CSRF_HEADER]
        assert first_session.json()["id"] != second_session.json()["id"]
        assert first_token != second_token

        path = "/api/auth/me/locale"
        assert (
            client.put(
                path, json={"locale": "en-GB"}, headers={CSRF_HEADER: first_token}
            ).status_code
            == 403
        )
        with Session(create_db_engine(settings.db_url)) as db:
            assert db.scalars(
                select(User.locale).where(User.role == "client")
            ).all() == [
                None,
                None,
            ]
            assert (
                db.scalar(
                    select(AuditLog.id).where(AuditLog.action == "auth.locale.update")
                )
                is None
            )

        saved = client.put(
            path, json={"locale": "en-GB"}, headers={CSRF_HEADER: second_token}
        )
        assert saved.status_code == 200
        assert saved.json() == {**second_session.json(), "locale": "en-GB"}


def test_login_errors_and_csrf(settings: Settings) -> None:
    with browser(settings, "admin") as client:
        credentials = {"identifier": "administrator", "password": "admin-password"}
        assert client.post("/api/auth/login", json=credentials).status_code == 403
        headers = csrf(client)
        assert client.post("/api/auth/login", json=credentials).status_code == 403
        response = login(client, "administrator", "wrong-password")
        assert response.status_code == 401
        assert response.json() == login(client, "unknown", "wrong-password").json()
        assert client.cookies.get(SESSION_COOKIE) is None

        secret = "private-password" * 100
        response = client.post(
            "/api/auth/login",
            json={**credentials, "password": secret},
            headers=headers,
        )
        assert response.status_code == 422
        assert secret not in response.text


def test_session_cookies_logout_and_audit(settings: Settings) -> None:
    with browser(settings, "admin") as client:
        response = login(client, " Administrator ", "admin-password")
        assert response.status_code == 200
        assert response.json()["user"]["role"] == "admin"
        assert response.headers["cache-control"] == "no-store"
        token = client.cookies[SESSION_COOKIE]
        csrf_token = response.json()["csrf_token"]
        for cookie in response.headers.get_list("set-cookie"):
            attrs = cookie.lower().split("; ")
            assert attrs[0].startswith("__host-lpanel-")
            assert {"httponly", "secure", "samesite=lax", "path=/"} <= set(attrs)
            assert not any(attr.startswith("domain=") for attr in attrs)
        current = client.get("/api/admin/me")
        assert current.json() == response.json()["user"]
        assert current.headers[CSRF_HEADER] == csrf_token

        with Session(create_db_engine(settings.db_url)) as db:
            session = db.scalars(select(LoginSession)).one()
            assert session.token_hash == auth.token_hash(token)
            assert session.csrf_token == csrf_token
        assert client.post("/api/auth/logout").status_code == 403
        assert (
            client.post(
                "/api/auth/logout",
                headers={
                    "Cookie": f"{SESSION_COOKIE}={token}; {CSRF_COOKIE}=wrong",
                    CSRF_HEADER: "wrong",
                },
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/auth/logout", headers={CSRF_HEADER: csrf_token}
            ).status_code
            == 204
        )
        assert client.cookies.get(SESSION_COOKIE) is None
        assert (
            client.get(
                "/api/admin/me", headers={"Cookie": f"{SESSION_COOKIE}={token}"}
            ).status_code
            == 401
        )

    with Session(create_db_engine(settings.db_url)) as db:
        rows = db.scalars(auth_audit_rows.order_by(AuditLog.id)).all()
        attempt, logged_in, logged_out = rows
        assert [row.action for row in rows] == [
            "auth.login_attempt",
            "auth.login",
            "auth.logout",
        ]
        assert attempt.user_id is None and attempt.target == "auth:admin"
        assert logged_in.user_id == logged_out.user_id is not None
        assert all(row.ip == "192.0.2.1" for row in rows)
        assert db.scalars(select(LoginSession)).all() == []


def test_role_domains_and_admin_host_check(settings: Settings) -> None:
    with browser(settings, "admin") as admin, browser(settings, "client") as client:
        assert client.get("/api/client/me").status_code == 401
        assert (
            client.get(
                "/api/client/me", headers={"Cookie": f"{SESSION_COOKIE}=unrecognized"}
            ).status_code
            == 401
        )
        assert (
            login(admin, "customer@example.test", "customer-password").status_code
            == 401
        )
        assert login(client, "administrator", "admin-password").status_code == 401
        assert login(admin, "admin@example.test", "admin-password").status_code == 200
        assert (
            login(client, "CUSTOMER@EXAMPLE.TEST", "customer-password").status_code
            == 200
        )
        assert client.get("/api/client/me").json()["email"] == "customer@example.test"
        assert admin.get("/api/client/profile").status_code == 403
        assert client.get("/api/admin/me").status_code == 403
        client_cookie = {"Cookie": f"{SESSION_COOKIE}={client.cookies[SESSION_COOKIE]}"}
        assert admin.get("/api/admin/me", headers=client_cookie).status_code == 401

        admin_cookie = {"Cookie": f"{SESSION_COOKIE}={admin.cookies[SESSION_COOKIE]}"}
        assert admin.get("/api/admin/me", headers=admin_cookie).status_code == 200
        for host in (
            settings.panel_domain,
            settings.landing_domain,
            f"{settings.admin_domain}:443",
        ):
            response = admin.get(
                "/api/admin/me",
                headers=admin_cookie
                | {"Host": host, "X-Forwarded-Host": settings.admin_domain},
            )
            assert response.status_code == 403
            assert response.json()["detail"] == "Administrator host required."
        assert (
            admin.get(f"https://{settings.panel_domain}/api/client/me").status_code
            == 401
        )
        assert (
            admin.get(f"https://{settings.landing_domain}/api/auth/csrf").status_code
            == 403
        )


def test_profile_token_is_bound_to_the_loading_session(settings: Settings) -> None:
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.add(
            User(
                email="second@example.test",
                password_hash=auth.password_hasher.hash("second-password"),
                role="client",
                name="Second customer",
                email_verified_at=auth.utcnow(),
            )
        )

    with browser(settings, "client") as client:
        assert client.get("/api/client/profile").status_code == 401
        first = login(client, "customer@example.test", "customer-password")
        assert first.status_code == 200
        profile = client.get("/api/client/profile")
        assert profile.status_code == 200
        assert profile.json() == first.json()
        assert profile.headers["cache-control"] == "no-store"
        assert "set-cookie" not in profile.headers

        second = login(client, "second@example.test", "second-password")
        assert second.status_code == 200
        assert client.get("/api/client/profile").json() == second.json()
        assert profile.json()["csrf_token"] != second.json()["csrf_token"]
        # Logout uses the same authenticated CSRF check as client mutations.
        stale = {CSRF_HEADER: profile.json()["csrf_token"]}
        assert client.post("/api/auth/logout", headers=stale).status_code == 403
        stale_cookie = (
            f"{SESSION_COOKIE}={client.cookies[SESSION_COOKIE]}; "
            f"{CSRF_COOKIE}={stale[CSRF_HEADER]}"
        )
        assert (
            client.post(
                "/api/auth/logout", headers=stale | {"Cookie": stale_cookie}
            ).status_code
            == 403
        )
        assert client.get("/api/client/me").json() == second.json()["user"]
        current = {CSRF_HEADER: second.json()["csrf_token"]}
        assert client.post("/api/auth/logout", headers=current).status_code == 204


def test_session_expires(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    now = auth.utcnow()
    with browser(settings, "admin") as client:
        monkeypatch.setattr(auth, "utcnow", lambda: now)
        assert login(client, "administrator", "admin-password").status_code == 200
        monkeypatch.setattr(auth, "utcnow", lambda: now + auth.SESSION_LIFETIME)
        assert client.get("/api/admin/me").status_code == 401


@pytest.mark.parametrize(
    ("peer", "retry_peer", "bucket", "sample_ip"),
    [
        ("192.0.2.1", "192.0.2.1", "192.0.2.1", "192.0.2.1"),
        ("127.0.0.2", "::ffff:127.0.0.3", "127.0.0.1", "127.0.0.1"),
        (
            "2001:db8:1234:5678::1",
            "2001:db8:1234:5678::2",
            "2001:db8:1234:5678::1",
            "2001:db8:1234:5678::2",
        ),
    ],
)
def test_login_rate_limit_per_ip(
    settings: Settings, peer: str, retry_peer: str, bucket: str, sample_ip: str
) -> None:
    with browser(settings, "admin", peer) as client:
        for n in range(5):
            response = login(
                client,
                f"unknown{n}",
                "wrong-password",
                **{"X-Forwarded-For": f"192.0.2.{n + 50}"},
            )
            assert response.status_code == 401
    with browser(settings, "admin", retry_peer) as client:
        response = login(client, "administrator", "admin-password")
        assert response.status_code == 429
        assert response.headers["retry-after"] == "900"

    with Session(create_db_engine(settings.db_url)) as db:
        rows = db.scalars(auth_audit_rows.order_by(AuditLog.id)).all()
        assert len(rows) == 6
        assert all(
            (row.action, row.target, row.ip, row.user_id, row.details)
            == ("auth.login_attempt", "auth:admin", bucket, None, {})
            for row in rows[:5]
        )
        sample = rows[-1]
        assert (
            sample.action,
            sample.target,
            sample.ip,
            sample.user_id,
            sample.details,
        ) == ("auth.login_throttled", "auth:admin", sample_ip, None, {"scope": "ip"})
        assert len(db.scalars(select(AuthAttempt)).all()) == 15
        ip_subjects = db.scalars(
            select(AuthAttempt.subject)
            .where(AuthAttempt.scope == "admin:login:ip")
            .distinct()
        ).all()
        assert ip_subjects == [auth.ip_bucket(bucket)]


def test_installed_api_only_listens_on_unix_sockets(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proxy_socket = tmp_path / "api.sock"
    exchange_socket = tmp_path / "pma.sock"
    monkeypatch.setattr(middleware, "PMA_EXCHANGE_SOCKET", str(exchange_socket))
    monkeypatch.setattr(cli, "PMA_EXCHANGE_SOCKET", str(exchange_socket))
    monkeypatch.setenv("LPANEL_API_PROXY_SOCKET", str(proxy_socket))
    monkeypatch.setenv("LPANEL_API_LISTEN", "ignored-for-installed-panels")
    monkeypatch.setenv("LPANEL_DB_URL", settings.db_url)
    monkeypatch.setenv("LPANEL_ADMIN_DOMAIN", settings.admin_domain)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)

    def proxy_group(name: str) -> SimpleNamespace:
        assert name == "lpanel-proxy"
        return SimpleNamespace(gr_gid=os.getgid())

    monkeypatch.setattr(cli.grp, "getgrnam", proxy_group)

    async def check(server: uvicorn.Server, sockets: list[socket.socket]) -> None:
        task = asyncio.create_task(server.serve(sockets=sockets))
        try:
            async with asyncio.timeout(20):
                while not server.started:
                    if task.done():
                        await task
                        pytest.fail("server exited before startup")
                    await asyncio.sleep(0.01)
                forwarded = {
                    "Host": settings.admin_domain,
                    "X-Real-IP": "192.0.2.10",
                    "X-Forwarded-For": "192.0.2.99",
                }
                reader, writer = await asyncio.open_unix_connection(exchange_socket)
                try:
                    body = b'{"token":"' + b"a" * 43 + b"." + b"b" * 64 + b'"}'
                    writer.write(
                        b"POST /api/internal/phpmyadmin/exchange HTTP/1.0\r\n"
                        b"Host: localhost\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode()
                        + body
                    )
                    await writer.drain()
                    assert (await reader.read()).startswith(b"HTTP/1.1 404")
                finally:
                    writer.close()
                    await writer.wait_closed()
                async with AsyncClient(
                    base_url="http://localhost",
                    transport=AsyncHTTPTransport(uds=str(exchange_socket)),
                ) as exchange:
                    for path in (
                        "/api/health",
                        "/api/auth/csrf",
                        "/api/internal/phpmyadmin/session",
                        f"{PMA_EXCHANGE_PATH}/",
                        "/openapi.json",
                    ):
                        assert (await exchange.get(path)).status_code == 403
                    response = await exchange.post(
                        PMA_EXCHANGE_PATH, content=b"x" * (PMA_EXCHANGE_LIMIT + 1)
                    )
                    assert response.status_code == 413
                async with AsyncClient(
                    base_url=f"http://{settings.admin_domain}",
                    transport=AsyncHTTPTransport(uds=str(proxy_socket)),
                ) as proxy:
                    assert (
                        await proxy.post(
                            PMA_EXCHANGE_PATH,
                            headers=forwarded | {"X-Real-IP": "127.0.0.1"},
                            json={"token": "a" * 43},
                        )
                    ).status_code == 403
                    assert (
                        await proxy.get("/api/health", headers=forwarded)
                    ).status_code == 200
                    assert (await proxy.get("/api/auth/csrf")).status_code == 400
                    response = await proxy.get("/api/auth/csrf", headers=forwarded)
                    assert response.status_code == 200
                    token = response.json()["csrf_token"]
                    for attempt in range(6):
                        response = await proxy.post(
                            "/api/auth/login",
                            headers=forwarded
                            | {
                                "X-Forwarded-For": f"192.0.2.{50 + attempt}",
                                "Cookie": f"{CSRF_COOKIE}={token}",
                                CSRF_HEADER: token,
                            },
                            json={"identifier": f"unknown{attempt}", "password": "bad"},
                        )
                        assert response.status_code == (401 if attempt < 5 else 429)

                    response = await proxy.get(
                        "/api/auth/csrf",
                        headers=[
                            ("x-real-ip", "192.0.2.10"),
                            ("x-real-ip", "192.0.2.99"),
                        ],
                    )
                    assert response.status_code == 400
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=5)

    def run(server: uvicorn.Server, sockets: list[socket.socket]) -> None:
        assert not server.config.proxy_headers
        assert [listener.family for listener in sockets] == [
            socket.AF_UNIX,
            socket.AF_UNIX,
        ]
        assert [listener.getsockname() for listener in sockets] == [
            str(proxy_socket),
            str(exchange_socket),
        ]
        assert not sockets[1].get_inheritable()
        assert stat.S_IMODE(proxy_socket.stat().st_mode) == 0o660
        assert proxy_socket.stat().st_gid == os.getgid()
        asyncio.run(check(server, sockets))

    monkeypatch.setattr(uvicorn.Server, "run", run)
    monkeypatch.setenv("LISTEN_PID", str(os.getpid()))
    monkeypatch.setenv("LISTEN_FDS", "1")
    monkeypatch.setenv("LISTEN_FDNAMES", "pma-exchange")
    original_umask = os.umask(0o077)
    try:
        with socket.socket(socket.AF_UNIX) as exchange:
            exchange.bind(str(exchange_socket))
            exchange.listen()

            def open_socket(
                family: int = socket.AF_UNIX, *, fileno: int | None = None
            ) -> socket.socket:
                if fileno is None:
                    return socket.socket(family)
                assert fileno == 3
                inherited = socket.socket(fileno=os.dup(exchange.fileno()))
                inherited.set_inheritable(True)
                return inherited

            monkeypatch.setattr(
                cli,
                "socket",
                SimpleNamespace(socket=open_socket, AF_UNIX=socket.AF_UNIX),
            )
            cli.serve()
    finally:
        os.umask(original_umask)
    assert not proxy_socket.exists()
    with Session(create_db_engine(settings.db_url)) as db:
        rows = db.scalars(auth_audit_rows.order_by(AuditLog.id)).all()
        assert [row.ip for row in rows] == ["192.0.2.10"] * 6
        assert [row.action for row in rows] == ["auth.login_attempt"] * 5 + [
            "auth.login_throttled"
        ]


@pytest.mark.parametrize("content_length", [None, AUTH_BODY_LIMIT + 1, 1])
def test_auth_body_limit_rejects_before_routing(
    settings: Settings, content_length: int | None
) -> None:
    app = create_app(settings)
    headers = [
        (b"host", settings.admin_domain.encode()),
        (b"content-type", b"application/json"),
    ]
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/auth/login",
        "headers": headers,
    }
    chunks: Iterator[bytes] = iter((b"x" * AUTH_BODY_LIMIT, b"x"))
    reads = 0
    messages: list[Message] = []

    async def receive() -> Message:
        nonlocal reads
        reads += 1
        return {"type": "http.request", "body": next(chunks), "more_body": True}

    async def send(message: Message) -> None:
        messages.append(message)

    asyncio.run(app(scope, receive, send))
    assert reads == (0 if content_length == AUTH_BODY_LIMIT + 1 else 2)
    assert messages[0]["status"] == 413
    assert b"x" * 16 not in messages[1]["body"]


def test_auth_body_limit_accepts_exact_limit(settings: Settings) -> None:
    with browser(settings, "admin") as client:
        credentials = b'{"identifier":"administrator","password":"admin-password"}'
        padding = b" " * (AUTH_BODY_LIMIT - len(credentials))
        response = client.post(
            "/api/auth/login",
            headers=csrf(client) | {"Content-Type": "application/json"},
            content=iter((credentials, padding)),
        )
        assert response.status_code == 200


@pytest.mark.parametrize(
    ("path", "email", "action"),
    [
        ("forgot-password", "missing@example.test", "request_reset"),
        ("request-verification", "customer@example.test", "request_verify"),
    ],
)
def test_email_requests_audit_attempts_without_issuing_token(
    settings: Settings, path: str, email: str, action: str
) -> None:
    with browser(settings, "client") as client:
        response = client.post(
            f"/api/auth/{path}", json={"email": email}, headers=csrf(client)
        )
        assert (response.status_code, response.content) == (202, b"")

    with Session(create_db_engine(settings.db_url)) as db:
        row = db.scalars(auth_audit_rows).one()
        assert (row.action, row.target, row.ip, row.user_id, row.details) == (
            f"auth.{action}_attempt",
            "auth:client",
            "192.0.2.1",
            None,
            {},
        )
        attempts = db.scalars(select(AuthAttempt)).all()
        assert {attempt.scope for attempt in attempts} == {
            f"client:{action}:ip",
            f"client:{action}:identity",
        }
        assert db.scalars(select(EmailToken)).all() == []
        assert db.scalars(select(OutboxEmail)).all() == []


@pytest.mark.parametrize(
    ("path", "data"),
    [
        (
            "login",
            {"identifier": "customer@example.test", "password": "wrong-password"},
        ),
        ("forgot-password", {"email": "customer@example.test"}),
    ],
)
def test_auth_request_rolls_back_when_attempt_audit_fails(
    settings: Settings, path: str, data: dict[str, str]
) -> None:
    with create_db_engine(settings.db_url).begin() as conn:
        conn.exec_driver_sql("""
            CREATE TRIGGER reject_attempt_audit BEFORE INSERT ON audit_log
            WHEN NEW.action IN ('auth.login_attempt', 'auth.request_reset_attempt')
            BEGIN SELECT RAISE(ABORT, 'audit insert failed'); END
        """)

    with TestClient(
        create_app(settings),
        base_url=f"https://{settings.panel_domain}",
        raise_server_exceptions=False,
    ) as client:
        response = client.post(f"/api/auth/{path}", json=data, headers=csrf(client))
        assert response.status_code == 500

    with Session(create_db_engine(settings.db_url)) as db:
        assert db.scalar(auth_audit_rows) is None
        for model in (AuthAttempt, LoginSession, EmailToken, OutboxEmail):
            assert db.execute(select(model)).first() is None


def test_client_login_attempts_cannot_exhaust_admin_budget(settings: Settings) -> None:
    with browser(settings, "client") as client, browser(settings, "admin") as admin:
        for _ in range(5):
            assert (
                login(client, "admin@example.test", "wrong-password").status_code == 401
            )
        assert login(client, "admin@example.test", "wrong-password").status_code == 429

        # The identity and source IP are the same as the exhausted client buckets.
        assert login(admin, "administrator", "admin-password").status_code == 200


def test_client_reset_requests_cannot_exhaust_admin_budget(settings: Settings) -> None:
    request = {"email": "admin@example.test"}
    with browser(settings, "client") as client, browser(settings, "admin") as admin:
        for _ in range(5):
            response = client.post(
                "/api/auth/forgot-password", json=request, headers=csrf(client)
            )
            assert response.status_code == 202
        assert (
            client.post(
                "/api/auth/forgot-password", json=request, headers=csrf(client)
            ).status_code
            == 429
        )
        assert (
            admin.post(
                "/api/auth/forgot-password", json=request, headers=csrf(admin)
            ).status_code
            == 202
        )

    with Session(create_db_engine(settings.db_url)) as db:
        assert db.scalars(select(OutboxEmail)).one().to == request["email"]


def test_login_rate_limit_per_email_survives_restart(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = auth.utcnow()
    monkeypatch.setattr(auth, "utcnow", lambda: now)
    for n in range(5):
        with browser(settings, "admin", f"192.0.2.{n + 2}") as client:
            identifier = "administrator" if n % 2 else " ADMIN@EXAMPLE.TEST "
            assert login(client, identifier, "wrong-password").status_code == 401
    with browser(settings, "admin", "192.0.2.10") as client:
        assert login(client, "admin@example.test", "wrong-password").status_code == 429
        assert login(client, "admin@example.test", "admin-password").status_code == 200
        monkeypatch.setattr(auth, "utcnow", lambda: now + auth.RATE_WINDOW)
        assert login(client, "admin@example.test", "admin-password").status_code == 200


@pytest.mark.parametrize("bucket", ["ip", "pair"])
def test_login_checks_rate_limit_before_waiting_for_hash(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, bucket: str
) -> None:
    ip = "192.0.2.1"
    other_ip = "192.0.2.2"
    monkeypatch.setattr(login_history, "MAX_UNATTRIBUTED_FAILURES", 1)
    now = auth.utcnow().replace(hour=12, minute=0, second=0, microsecond=0)
    monkeypatch.setattr(auth, "utcnow", lambda: now)
    scope = (
        "admin:login:ip"
        if bucket == "ip"
        else (f"admin:login:pair:{auth.token_hash('admin@example.test')}")
    )
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.add_all(
            AuthAttempt(scope=scope, subject=address, attempted_at=now)
            for address in (ip, other_ip)
            for _ in range(auth.ATTEMPT_LIMIT)
        )

    hasher = Mock()
    monkeypatch.setattr(auth, "password_hasher", hasher)
    with (
        auth.password_hash_slot(),
        auth.password_hash_slot(),
        browser(settings, "admin", ip) as client,
        browser(settings, "admin", other_ip) as other,
    ):
        hash_slot = Mock(wraps=auth.password_hash_slot)
        monkeypatch.setattr(auth, "password_hash_slot", hash_slot)
        response = login(client, "administrator", "admin-password")
        assert response.status_code == 429
        assert response.headers["retry-after"] == "900"
        for _ in range(2):
            assert login(client, "administrator", "admin-password").status_code == 429
        assert login(other, "administrator", "admin-password").status_code == 429
        hash_slot.assert_not_called()
        hasher.verify.assert_not_called()

    with Session(create_db_engine(settings.db_url)) as db:
        assert len(db.scalars(select(AuthAttempt)).all()) == 2 * auth.ATTEMPT_LIMIT
        sample = db.scalars(auth_audit_rows).one()
        assert sample.action == "auth.login_throttled"
        assert (sample.target, sample.user_id, sample.ip) == ("auth:admin", None, ip)
        assert sample.details == {"scope": bucket}
        rejection, summary, overflow = db.scalars(
            select(LoginEvent).order_by(LoginEvent.id)
        ).all()
        assert rejection.ip == ip and rejection.source == "panel"
        assert not rejection.success and rejection.two_factor_used is False
        assert rejection.user_id is None and rejection.principal is None
        assert rejection.throttle_scope == summary.throttle_scope == bucket
        assert rejection.attempt_count == 1 and rejection.first_seen_at is None
        assert summary.ip == ip and summary.user_id is None and not summary.success
        assert summary.attempt_count == 2
        assert rejection.occurred_at <= summary.first_seen_at <= summary.occurred_at
        assert overflow.ip == other_ip and overflow.attempt_count == 1
        assert overflow.throttle_scope == bucket and overflow.first_seen_at == now


def test_login_records_throttle_if_bucket_fills_before_charge(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    ip = "192.0.2.1"
    engine = create_db_engine(settings.db_url)

    @contextmanager
    def fill_bucket(*, wait: float, priority: bool) -> Iterator[None]:
        with Session(engine) as db, db.begin():
            now = auth.utcnow()
            db.add_all(
                AuthAttempt(scope="admin:login:ip", subject=ip, attempted_at=now)
                for _ in range(auth.ATTEMPT_LIMIT)
            )
        yield

    hasher = Mock()
    monkeypatch.setattr(auth, "password_hash_slot", fill_bucket)
    monkeypatch.setattr(auth, "password_hasher", hasher)
    with browser(settings, "admin", ip) as client:
        assert login(client, "administrator", "admin-password").status_code == 429
        assert client.cookies.get(SESSION_COOKIE) is None
    hasher.verify.assert_not_called()

    with Session(engine) as db:
        rejection = db.scalars(select(LoginEvent)).one()
        assert rejection.ip == ip and not rejection.success
        assert rejection.user_id is None and rejection.principal is None
        sample = db.scalars(auth_audit_rows).one()
        assert sample.action == "auth.login_throttled"
        assert sample.details == {"scope": "ip"}


@pytest.mark.parametrize("table", ["login_events", "audit_log"])
def test_login_remains_throttled_if_sample_transaction_fails(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, table: str
) -> None:
    ip = "192.0.2.1"
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        now = auth.utcnow()
        db.add_all(
            AuthAttempt(scope="admin:login:ip", subject=ip, attempted_at=now)
            for _ in range(auth.ATTEMPT_LIMIT)
        )
        db.connection().exec_driver_sql(f"""
            CREATE TRIGGER reject_login_sample BEFORE INSERT ON {table}
            BEGIN SELECT RAISE(ABORT, 'simulated storage failure'); END
            """)

    hasher = Mock()
    monkeypatch.setattr(auth, "password_hasher", hasher)
    with browser(settings, "admin", ip) as client:
        response = login(client, "administrator", "admin-password")
        assert response.status_code == 429
        assert response.headers["retry-after"] == "900"
        assert client.cookies.get(SESSION_COOKIE) is None
    hasher.verify.assert_not_called()
    with Session(engine) as db:
        assert db.scalar(select(LoginEvent)) is None
        assert db.scalar(auth_audit_rows) is None


def test_successful_logins_do_not_charge_identity(settings: Settings) -> None:
    for i in range(auth.ATTEMPT_LIMIT + 1):
        with browser(settings, "admin", f"192.0.2.{i + 2}") as client:
            assert login(client, "administrator", "admin-password").status_code == 200
    with Session(create_db_engine(settings.db_url)) as db:
        assert (
            db.scalar(
                select(AuthAttempt.id).where(
                    AuthAttempt.scope == "admin:login:identity"
                )
            )
            is None
        )


def test_charge_attempt_buckets_ipv6_and_prunes_an_indexed_batch(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(auth, "CREDENTIAL_CLEANUP_BATCH", 2)
    engine = create_db_engine(settings.db_url)
    now = auth.utcnow()
    with Session(engine) as db, db.begin():
        db.add_all(
            AuthAttempt(
                scope="obsolete", subject=str(i), attempted_at=now - auth.RATE_WINDOW
            )
            for i in range(3)
        )
    with engine.connect() as connection:
        expired = auth.expired_attempts(now).compile(
            engine, compile_kwargs={"literal_binds": True}
        )
        plan = connection.exec_driver_sql(f"EXPLAIN QUERY PLAN {expired}").all()
        assert any("ix_auth_attempts_attempted_at" in row[3] for row in plan)
        assert all("TEMP B-TREE" not in row[3] for row in plan)
    with Session(engine) as db:
        for i in range(auth.ATTEMPT_LIMIT):
            with db.begin():
                auth.charge_attempt(
                    db, "request_reset", "admin", f"2001:db8::a{i}", f"email-{i}", now
                )
            if i == 0:
                with db.begin():
                    assert db.scalars(
                        select(AuthAttempt.subject).where(
                            AuthAttempt.scope == "obsolete"
                        )
                    ).all() == ["2"]
        with pytest.raises(auth.RateLimited), db.begin():
            auth.charge_attempt(
                db, "request_reset", "admin", "2001:db8::100", "another", now
            )
        with db.begin():
            auth.charge_attempt(
                db, "request_reset", "admin", "2001:db8:0:1::100", "another", now
            )


@pytest.mark.parametrize("path", ["reset-password", "verify-email"])
@pytest.mark.parametrize(
    "length, status", [(11, 422), (12, 400), (128, 400), (129, 422)]
)
def test_token_password_length_bounds(
    settings: Settings, path: str, length: int, status: int
) -> None:
    with browser(settings, "client") as client:
        response = client.post(
            f"/api/auth/{path}",
            headers=csrf(client),
            json={"token": "unknown-token", "password": "🎈" * length},
        )
        assert response.status_code == status


def test_verification_token_is_single_use_and_role_bound(settings: Settings) -> None:
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.execute(
            update(User).where(User.role == "client").values(email_verified_at=None)
        )
    with browser(settings, "client") as client, browser(settings, "admin") as admin:
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 401
        )
        request = {"email": " CUSTOMER@EXAMPLE.TEST "}
        assert (
            client.post(
                "/api/auth/request-verification", json=request, headers=csrf(client)
            ).status_code
            == 202
        )
        token = {"token": mail_token(settings, "verify_email")}
        credentials = token | {"password": "mailbox-owner-password"}
        assert (
            client.post("/api/auth/verify-email", json=credentials).status_code == 403
        )
        assert (
            admin.post(
                "/api/auth/verify-email", json=token, headers=csrf(admin)
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/auth/reset-password",
                json=token | {"password": "new-password"},
                headers=csrf(client),
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/auth/verify-email", json=token, headers=csrf(client)
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/auth/verify-email", json=credentials, headers=csrf(client)
            ).status_code
            == 204
        )
        assert (
            client.post(
                "/api/auth/verify-email", json=credentials, headers=csrf(client)
            ).status_code
            == 400
        )
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 401
        )
        assert (
            login(client, "customer@example.test", credentials["password"]).status_code
            == 200
        )


def test_password_reset_is_single_use_and_revokes_sessions(settings: Settings) -> None:
    with browser(settings, "client") as client:
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 200
        )
        for email in ("customer@example.test", "unknown@example.test"):
            response = client.post(
                "/api/auth/forgot-password", json={"email": email}, headers=csrf(client)
            )
            assert (response.status_code, response.content) == (202, b"")
        token = mail_token(settings, "password_reset")
        with browser(settings, "client", "192.0.2.99") as attacker:
            for _ in range(auth.ATTEMPT_LIMIT):
                assert (
                    login(
                        attacker, "customer@example.test", "wrong-password"
                    ).status_code
                    == 401
                )

        def redeem(password: str) -> tuple[int, str]:
            with browser(settings, "client") as guest:
                response = guest.post(
                    "/api/auth/reset-password",
                    json={"token": token, "password": password},
                    headers=csrf(guest),
                )
                return response.status_code, password

        with ThreadPoolExecutor(max_workers=2) as executor:
            first, second = sorted(
                executor.map(redeem, ["new-password-1", "new-password-2"])
            )
        assert (first[0], second[0]) == (204, 400)
        with Session(create_db_engine(settings.db_url)) as db:
            assert (
                db.scalar(
                    select(AuthAttempt.id).where(
                        AuthAttempt.scope == "client:login:identity"
                    )
                )
                is None
            )
            assert (
                db.scalar(
                    select(AuthAttempt.id).where(
                        AuthAttempt.scope.startswith("client:login:pair:")
                    )
                )
                is None
            )
            assert (
                db.scalar(
                    select(AuthAttempt.id).where(
                        AuthAttempt.scope == "client:login:ip",
                        AuthAttempt.subject == "192.0.2.99",
                    )
                )
                is not None
            )
        assert client.get("/api/client/me").status_code == 401
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 401
        )
        assert login(client, "customer@example.test", first[1]).status_code == 200

    with Session(create_db_engine(settings.db_url)) as db:
        stored = db.scalars(select(EmailToken)).one()
        assert stored.used_at is not None
        assert db.scalars(select(AuditLog).where(AuditLog.action == "auth.reset")).one()


def test_expired_credentials_are_purged_in_bounded_batches(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = create_db_engine(settings.db_url)
    now = auth.utcnow()
    monkeypatch.setattr(auth, "utcnow", lambda: now)
    monkeypatch.setattr(auth, "CREDENTIAL_CLEANUP_BATCH", 1)
    with Session(engine) as db, db.begin():
        user = db.scalars(select(User).where(User.role == "admin")).one()
        for index, expires in enumerate(
            (now - timedelta(hours=1), now, now + timedelta(hours=1))
        ):
            db.add(
                LoginSession(
                    user_id=user.id,
                    token_hash=f"session-{index}",
                    csrf_token="csrf",
                    ip="127.0.0.1",
                    user_agent="",
                    expires_at=expires,
                )
            )
            db.add(
                EmailToken(
                    user_id=user.id,
                    token_hash=f"email-{index}",
                    kind="reset",
                    expires_at=expires,
                )
            )
    for first_remaining in (1, 2, 2):
        auth.purge_expired_credentials(engine)
        with Session(engine) as db:
            assert db.scalars(
                select(LoginSession.token_hash).order_by(LoginSession.id)
            ).all() == [f"session-{index}" for index in range(first_remaining, 3)]
            assert db.scalars(
                select(EmailToken.token_hash).order_by(EmailToken.id)
            ).all() == [f"email-{index}" for index in range(first_remaining, 3)]


def test_email_token_expires_after_one_hour(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = auth.utcnow()
    monkeypatch.setattr(auth, "utcnow", lambda: now)
    with browser(settings, "client") as client:
        assert (
            client.post(
                "/api/auth/forgot-password",
                json={"email": "customer@example.test"},
                headers=csrf(client),
            ).status_code
            == 202
        )
        token = mail_token(settings, "password_reset")
        monkeypatch.setattr(auth, "utcnow", lambda: now + timedelta(hours=1))
        response = client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "new-password"},
            headers=csrf(client),
        )
        assert response.status_code == 400


@pytest.mark.parametrize("kind", ["verify", "reset"])
@pytest.mark.parametrize("invalid", ["unknown", "expired", "used"])
def test_invalid_email_token_never_starts_write_transaction(
    settings: Settings, kind: auth.EmailPurpose, invalid: str
) -> None:
    app = create_app(settings)
    token = "invalid-token"
    now = auth.utcnow()
    if invalid != "unknown":
        with Session(app.state.db) as db, db.begin():
            user_id = db.scalar(select(User.id).where(User.role == "client"))
            assert user_id is not None
            db.add(
                EmailToken(
                    user_id=user_id,
                    kind=kind,
                    token_hash=auth.token_hash(token),
                    expires_at=now + timedelta(hours=-1 if invalid == "expired" else 1),
                    used_at=now if invalid == "used" else None,
                )
            )

    write_transactions = 0

    @event.listens_for(app.state.db, "before_cursor_execute")
    def count_writes(
        _conn: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        nonlocal write_transactions
        if statement == "BEGIN IMMEDIATE":
            write_transactions += 1

    payload = {"token": token, "password": "new-password"}
    path = "reset-password" if kind == "reset" else "verify-email"
    # Count writes from the request without running the lifespan cleanup.
    client = TestClient(app, base_url=f"https://{settings.panel_domain}")
    headers = csrf(client)
    response = client.post(f"/api/auth/{path}", json=payload, headers=headers)

    assert response.status_code == 400
    assert write_transactions == 0


def test_login_and_reset_share_password_hash_slots(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    with browser(settings, "client") as client:
        assert (
            client.post(
                "/api/auth/forgot-password",
                json={"email": "customer@example.test"},
                headers=csrf(client),
            ).status_code
            == 202
        )
    reset = {
        "token": mail_token(settings, "password_reset"),
        "password": "new-password",
    }

    hasher = auth.password_hasher
    verify_started, hash_started, resume = Event(), Event(), Event()

    def hold_verification(stored_hash: str, password: str) -> bool:
        verify_started.set()
        assert resume.wait(timeout=15)
        return hasher.verify(stored_hash, password)

    def hold_hashing(password: str) -> str:
        hash_started.set()
        assert resume.wait(timeout=15)
        return hasher.hash(password)

    limited_hasher = Mock()
    limited_hasher.verify.side_effect = hold_verification
    limited_hasher.hash.side_effect = hold_hashing
    monkeypatch.setattr(auth, "password_hasher", limited_hasher)

    def admin_login() -> Response:
        with browser(settings, "admin") as client:
            return login(client, "administrator", "admin-password")

    def redeem() -> Response:
        with browser(settings, "client") as client:
            return client.post(
                "/api/auth/reset-password", json=reset, headers=csrf(client)
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        pending_login = executor.submit(admin_login)
        pending_reset = executor.submit(redeem)
        try:
            assert verify_started.wait(timeout=5)
            assert hash_started.wait(timeout=5)
            for response in (admin_login(), redeem()):
                assert response.status_code == 503
                assert response.headers["retry-after"] == "1"
            limited_hasher.verify.assert_called_once()
            limited_hasher.hash.assert_called_once()
            with Session(create_db_engine(settings.db_url)) as db:
                assert len(db.scalars(select(AuthAttempt)).all()) == 4
                assert db.scalars(select(EmailToken)).one().used_at is None
        finally:
            resume.set()
        assert pending_login.result().status_code == 200
        assert pending_reset.result().status_code == 204

    assert admin_login().status_code == 200
    assert redeem().status_code == 400
    limited_hasher.hash.assert_called_once()


def test_waiting_login_with_valid_session_gets_next_hash_slot(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    with browser(settings, "admin") as client:
        assert login(client, "administrator", "admin-password").status_code == 200
        cookie = client.cookies[SESSION_COOKIE]

    waiting = {False: Event(), True: Event()}
    condition = auth._password_hash_slots
    wait = condition.wait

    def observe_wait(timeout: float | None = None) -> bool:
        waiting[auth._priority_hash_waiters > 0].set()
        return wait(timeout)

    hasher = Mock()
    hasher.verify.return_value = True
    monkeypatch.setattr(condition, "wait", observe_wait)
    monkeypatch.setattr(auth, "LOGIN_HASH_WAIT", 30)
    monkeypatch.setattr(auth, "password_hasher", hasher)
    engine = create_db_engine(settings.db_url)

    async def check() -> None:
        with auth.password_hash_slot():
            with auth.password_hash_slot():
                first = asyncio.create_task(
                    auth.login(
                        engine,
                        "admin",
                        "administrator",
                        "unrecognized",
                        "192.0.2.2",
                        "",
                        "fake-cookie",
                    )
                )
                assert await asyncio.to_thread(waiting[False].wait, 10)
                second = asyncio.create_task(
                    auth.login(
                        engine,
                        "admin",
                        "administrator",
                        "prior-session",
                        "192.0.2.3",
                        "",
                        cookie,
                    )
                )
                assert await asyncio.to_thread(waiting[True].wait, 10)
            async with asyncio.timeout(10):
                assert await second is not None
                assert await first is not None

    asyncio.run(check())
    assert [call.args[1] for call in hasher.verify.call_args_list] == [
        "prior-session",
        "unrecognized",
    ]


def test_immediate_hash_operations_can_take_an_available_slot_with_priority_waiters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auth, "_available_hash_slots", 1)
    monkeypatch.setattr(auth, "_priority_hash_waiters", 1)
    with auth.password_hash_slot():
        assert auth._available_hash_slots == 0


def test_login_queue_is_bounded_and_leaves_shared_workers_available(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    with browser(settings, "admin") as admin, browser(settings, "client") as client:
        assert login(admin, "administrator", "admin-password").status_code == 200
        assert (
            login(client, "customer@example.test", "customer-password").status_code
            == 200
        )
        admin_cookie = admin.cookies[SESSION_COOKIE]
        client_cookie = client.cookies[SESSION_COOKIE]

    hashing, waiting, priority_waiting, resume = Event(), Event(), Event(), Event()
    started = 0
    started_lock = Lock()
    waiting_threads: set[str] = set()
    wait = auth._password_hash_slots.wait

    def hold_verification(_stored_hash: str, _password: str) -> bool:
        nonlocal started
        with started_lock:
            started += 1
            if started == 2:
                hashing.set()
        assert resume.wait(timeout=15)
        return True

    def observe_wait(timeout: float | None = None) -> bool:
        if current_thread().name.startswith("lpanel-priority-login"):
            priority_waiting.set()
        waiting_threads.add(current_thread().name)
        if len(waiting_threads) == auth.LOGIN_WORKER_LIMIT - 2:
            waiting.set()
        return wait(timeout)

    monkeypatch.setattr(auth, "password_hasher", Mock(verify=hold_verification))
    monkeypatch.setattr(auth._password_hash_slots, "wait", observe_wait)
    monkeypatch.setattr(auth, "LOGIN_HASH_WAIT", 15)

    async def check() -> None:
        anyio.to_thread.current_default_thread_limiter().total_tokens = 2
        async with (
            AsyncClient(
                transport=ASGITransport(
                    app=create_app(settings), client=("192.0.2.2", 50000)
                ),
                base_url=f"https://{settings.admin_domain}",
            ) as client,
            AsyncClient(
                transport=ASGITransport(
                    app=create_app(settings), client=("192.0.2.3", 50000)
                ),
                base_url=f"https://{settings.admin_domain}",
            ) as priority_client,
        ):

            async def attempt(index: int) -> Response:
                return await client.post(
                    "/api/auth/login",
                    headers={"Cookie": f"{CSRF_COOKIE}=csrf", CSRF_HEADER: "csrf"},
                    json={"identifier": f"unknown{index}", "password": "wrong"},
                )

            pending = [
                asyncio.create_task(attempt(index))
                for index in range(auth.LOGIN_WORKER_LIMIT)
            ]
            priority: asyncio.Task[Response] | None = None
            try:
                async with asyncio.timeout(5):
                    assert await asyncio.to_thread(hashing.wait, 4)
                    assert await asyncio.to_thread(waiting.wait, 4)
                    overflow = await attempt(auth.LOGIN_WORKER_LIMIT)
                    assert overflow.status_code == 503
                    assert overflow.headers["retry-after"] == "1"
                    priority = asyncio.create_task(
                        priority_client.post(
                            "/api/auth/login",
                            headers={
                                "Cookie": f"{CSRF_COOKIE}=csrf; {SESSION_COOKIE}={admin_cookie}",
                                CSRF_HEADER: "csrf",
                            },
                            json={
                                "identifier": "administrator",
                                "password": "admin-password",
                            },
                        )
                    )
                    assert await asyncio.to_thread(priority_waiting.wait, 4)
                    assert (
                        await client.get(
                            "/api/admin/me",
                            headers={"Cookie": f"{SESSION_COOKIE}={admin_cookie}"},
                        )
                    ).status_code == 200
                    assert (
                        await client.get(
                            f"https://{settings.panel_domain}/api/client/me",
                            headers={"Cookie": f"{SESSION_COOKIE}={client_cookie}"},
                        )
                    ).status_code == 200
            finally:
                resume.set()
                responses = await asyncio.gather(*pending)

            statuses = [response.status_code for response in responses]
            assert statuses.count(401) == auth.ATTEMPT_LIMIT
            assert statuses.count(429) == auth.LOGIN_WORKER_LIMIT - auth.ATTEMPT_LIMIT
            assert priority is not None
            assert (await priority).status_code == 200
            assert started == auth.ATTEMPT_LIMIT + 1

    asyncio.run(check())


@pytest.mark.parametrize("role", ["admin", "client"])
def test_fetch_metadata_blocks_cross_site_api_writes(
    settings: Settings, role: auth.Role
) -> None:
    with browser(settings, role) as client:
        credentials = {
            "identifier": "administrator"
            if role == "admin"
            else "customer@example.test",
            "password": "admin-password" if role == "admin" else "customer-password",
        }
        assert (
            client.get(
                "/api/auth/csrf", headers={"Sec-Fetch-Site": "cross-site"}
            ).status_code
            == 200
        )
        headers = csrf(client)
        blocked = client.post(
            "/api/auth/login",
            json=credentials,
            headers=headers | {"Sec-Fetch-Site": "cross-site"},
        )
        assert blocked.status_code == 403
        assert blocked.headers["cache-control"] == "no-store"
        assert blocked.json()["detail"] == "Cross-site API request denied."
        assert (
            client.post(
                "/api/auth/login",
                json=credentials,
                headers=headers | {"Sec-Fetch-Site": "same-origin"},
            ).status_code
            == 200
        )
