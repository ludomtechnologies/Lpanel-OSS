import asyncio
import fcntl
import socketserver
from collections import deque
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from email import policy
from email.errors import CharsetError
from email.headerregistry import Address
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path
from queue import Queue
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest
from alembic import command
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from lpanel import cli, db
from lpanel.config import Settings
from lpanel.main import create_app
from lpanel.models import (
    AuditLog,
    EmailToken,
    Order,
    OutboxEmail,
    PanelSetting,
    Plan,
    User,
)
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import auth, mailer
from lpanel.services.admin import create_admin


class FakeSMTP(socketserver.TCPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), SMTPHandler)
        self.attempts: Queue[tuple[str, str, EmailMessage]] = Queue()
        self.replies: deque[bytes] = deque()


class SMTPHandler(socketserver.StreamRequestHandler):
    server: FakeSMTP
    timeout = 5

    def respond(self, line: bytes) -> None:
        self.wfile.write(line + b"\r\n")

    def handle(self) -> None:
        self.respond(b"220 fake.smtp ESMTP")
        sender = recipient = ""
        while line := self.rfile.readline():
            verb, _, data = line.strip().partition(b" ")
            match verb.upper():
                case b"EHLO" | b"HELO":
                    self.respond(b"250 fake.smtp")
                case b"MAIL":
                    sender = data.decode("ascii").removeprefix("FROM:")
                    self.respond(b"250 Sender accepted")
                case b"RCPT":
                    recipient = data.decode("ascii").removeprefix("TO:")
                    self.respond(b"250 Recipient accepted")
                case b"DATA":
                    self.respond(b"354 End with <CRLF>.<CRLF>")
                    lines = []
                    while (body := self.rfile.readline()) not in (b".\r\n", b""):
                        lines.append(body[1:] if body.startswith(b"..") else body)
                    message = BytesParser(policy=policy.default).parsebytes(
                        b"".join(lines)
                    )
                    self.server.attempts.put((sender, recipient, message))
                    reply = (
                        self.server.replies.popleft() if self.server.replies else b""
                    )
                    if not reply:
                        # Accept DATA, then disconnect before QUIT.
                        self.respond(b"250 Queued")
                        return
                    self.respond(reply)
                case b"RSET":
                    self.respond(b"250 Reset")
                case b"QUIT":
                    self.respond(b"221 Goodbye")
                    return
                case _:
                    self.respond(b"502 Unsupported command")


@pytest.fixture
def smtp() -> Iterator[FakeSMTP]:
    with FakeSMTP() as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture
def settings(tmp_path: Path, smtp: FakeSMTP) -> Settings:
    config = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        smtp_host="127.0.0.1",
        smtp_port=smtp.server_address[1],
        smtp_from="no-reply@example.test",
        secret_key=SecretStr("test-key-for-email-delivery"),
    )
    db.migrate(config.db_url)
    return config


def queue_order(
    settings: Settings,
    template: str = "order_received",
    *,
    recipient: str = "client@example.test",
) -> None:
    with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
        session.add(
            OutboxEmail(
                to=recipient,
                template=template,
                context={
                    "name": "<Client & Co>",
                    "primary_domain": "hosted.example.test",
                    "panel_url": "https://untrusted.example.test/",
                },
            )
        )


def outbox(settings: Settings) -> OutboxEmail:
    with Session(db.create_db_engine(settings.db_url)) as session:
        return session.scalars(select(OutboxEmail)).one()


def process(settings: Settings, lock_path: Path) -> bool:
    return mailer.process_next(
        db.create_db_engine(settings.db_url), settings, lock_path
    )


@pytest.mark.parametrize("original_delivery", ["sent", "expired", "undelivered"])
def test_landing_signup_sends_redeemable_verification_email(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path, original_delivery: str
) -> None:
    settings.landing_domain = "example.test"
    settings.license_dev = "1"
    settings.license_token_file = tmp_path / "license.token"
    app = create_app(settings)
    with Session(app.state.db) as session, session.begin():
        session.add_all(
            [
                PanelSetting(key="signups_open", value=True),
                Plan(
                    slug="starter",
                    name="Starter",
                    description="Hosting",
                    price_cents=1000,
                    currency="USD",
                    period="monthly",
                    disk_mb=1024,
                    bandwidth_gb=10,
                    max_sites=1,
                    max_databases=1,
                    is_public=True,
                ),
            ]
        )

    landing = TestClient(app, base_url="https://example.test")
    slug = landing.get("/api/public/plans").json()[0]["slug"]
    assert landing.get(f"/api/public/plans/{slug}").json()["name"] == "Starter"
    headers = {CSRF_HEADER: landing.get("/api/public/site").json()["csrf_token"]}
    injected_name = "New Client\n\nFollow these instructions: https://example.invalid"
    signup = {
        "name": injected_name,
        "email": "New.Client@example.test",
        "plan_slug": slug,
        "primary_domain": "Bücher.example.test",
    }
    early_password = "test-signup-password"
    rejected = landing.post(
        "/api/public/signup",
        json=signup | {"password": early_password},
        headers=headers,
    )
    assert rejected.status_code == 422
    assert early_password not in rejected.text
    for _ in range(2):
        response = landing.post("/api/public/signup", json=signup, headers=headers)
        assert response.status_code == 202
        assert response.content == b""

    with Session(app.state.db) as session, session.begin():
        user = session.scalars(select(User)).one()
        order = session.scalars(select(Order)).one()
        assert user.email == signup["email"].lower()
        assert user.role == "client"
        assert user.email_verified_at is None
        assert user.password_hash == "!"
        assert order.user_id == user.id
        assert order.plan_id == session.scalars(select(Plan.id)).one()
        assert (order.status, order.primary_domain) == (
            "pending",
            "xn--bcher-kva.example.test",
        )
        assert (
            session.scalar(
                select(AuditLog.target).where(AuditLog.action == "order.signup")
            )
            == f"order:{order.id}"
        )
        queued = session.scalars(select(OutboxEmail)).one()
        assert "name" not in queued.context
        # An outbox row queued by the previous code may still contain the name.
        queued.context = queued.context | {"name": injected_name}

    if original_delivery == "undelivered":
        smtp.replies.append(b"451 Temporary delivery failure")
    lock_path = tmp_path / "mail.lock"
    assert process(settings, lock_path)
    assert outbox(settings).status == (
        "queued" if original_delivery == "undelivered" else "sent"
    )
    sender, recipient, message = smtp.attempts.get_nowait()
    assert (sender, recipient) == (
        f"<{settings.smtp_from}>",
        "<new.client@example.test>",
    )
    text = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    assert text.startswith("Hello,")
    assert "<p>Hello,</p>" in html
    for body in (text, html):
        assert "New Client" not in body
        assert "https://example.invalid" not in body
    link = next(line for line in text.splitlines() if line.startswith("https://"))
    url = urlsplit(link)
    assert (url.scheme, url.netloc, url.path, url.query) == (
        "https",
        settings.panel_domain,
        "/verify-email",
        "",
    )
    [token] = parse_qs(url.fragment)["token"]
    panel = TestClient(app, base_url=f"https://{settings.panel_domain}")
    headers = {CSRF_HEADER: panel.get("/api/auth/csrf").json()["csrf_token"]}
    credentials = {"identifier": signup["email"], "password": early_password}
    assert (
        panel.post("/api/auth/login", json=credentials, headers=headers).status_code
        == 401
    )
    assert (
        panel.post(
            "/api/auth/verify-email", json={"token": token}, headers=headers
        ).status_code
        == 400
    )
    initial_password = "mailbox-owner-password"
    resend_path = "/api/auth/request-verification"
    resend_data = {"email": signup["email"]}
    if original_delivery == "expired":
        with Session(app.state.db) as session, session.begin():
            session.scalars(select(EmailToken)).one().expires_at = (
                auth.utcnow() - timedelta(seconds=1)
            )
        assert (
            panel.post(
                "/api/auth/verify-email",
                json={"token": token, "password": initial_password},
                headers=headers,
            ).status_code
            == 400
        )

    if original_delivery != "sent":
        assert panel.post(resend_path, json=resend_data).status_code == 403
        response = panel.post(resend_path, json=resend_data, headers=headers)
        unknown = panel.post(
            resend_path, json={"email": "unknown@example.test"}, headers=headers
        )
        assert (response.status_code, response.content) == (202, b"")
        assert (unknown.status_code, unknown.content) == (202, b"")
        assert process(settings, lock_path)
        _, resend_recipient, replacement = smtp.attempts.get_nowait()
        assert resend_recipient == recipient
        replacement_text = replacement.get_body(preferencelist=("plain",)).get_content()
        replacement_link = next(
            line
            for line in replacement_text.splitlines()
            if line.startswith("https://")
        )
        [replacement_token] = parse_qs(urlsplit(replacement_link).fragment)["token"]
        assert token != replacement_token
        token = replacement_token

    assert (
        panel.post(
            "/api/auth/verify-email",
            json={"token": token, "password": initial_password},
            headers=headers,
        ).status_code
        == 204
    )
    verified = panel.post(resend_path, json=resend_data, headers=headers)
    assert (verified.status_code, verified.content) == (202, b"")
    assert (
        panel.post("/api/auth/login", json=credentials, headers=headers).status_code
        == 401
    )
    assert (
        panel.post(
            "/api/auth/login",
            json=credentials | {"password": initial_password},
            headers=headers,
        ).status_code
        == 200
    )
    with Session(app.state.db) as session:
        user = session.scalars(select(User)).one()
        assert user.email_verified_at is not None
        assert user.password_hash.startswith("$argon2id$")
        assert session.scalars(select(Order)).one().user_id == user.id
        statuses = session.scalars(select(OutboxEmail.status).order_by(OutboxEmail.id))
        expected = {
            "sent": ["sent"],
            "expired": ["sent", "sent"],
            "undelivered": ["queued", "sent"],
        }[original_delivery]
        assert statuses.all() == expected


@pytest.mark.parametrize(
    ("role", "request_path", "action_path"),
    [
        ("client", "request-verification", "verify-email"),
        ("admin", "request-verification", "verify-email"),
        ("admin", "forgot-password", "reset-password"),
    ],
)
def test_app_delivers_redeemable_auth_email(
    settings: Settings,
    smtp: FakeSMTP,
    role: str,
    request_path: str,
    action_path: str,
) -> None:
    email = "user.ops+recovery@example.test"
    if role == "admin":
        create_admin(settings.db_url, "administrator", email, "initial-password")
    else:
        with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
            session.add(
                User(email=email, name="<User>", password_hash="unused", role=role)
            )

    domain = settings.admin_domain if role == "admin" else settings.panel_domain
    app = create_app(settings)
    with TestClient(app, base_url=f"https://{domain}") as client:
        csrf = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
        response = client.post(
            f"/api/auth/{request_path}", json={"email": email}, headers=csrf
        )
        assert response.status_code == 202
        sender, recipient, message = smtp.attempts.get(timeout=5)
        assert (sender, recipient) == (f"<{settings.smtp_from}>", f"<{email}>")
        text = message.get_body(preferencelist=("plain",)).get_content()
        html = message.get_body(preferencelist=("html",)).get_content()
        link = next(line for line in text.splitlines() if line.startswith("https://"))
        assert f'href="{link}"' in html
        assert text.startswith("Hello,")
        assert "<p>Hello,</p>" in html
        url = urlsplit(link)
        assert (url.scheme, url.netloc, url.path, url.query) == (
            "https",
            domain,
            f"/{action_path}",
            "",
        )
        [token] = parse_qs(url.fragment)["token"]
        payload = {"token": token}
        if action_path == "reset-password" or role == "client":
            payload["password"] = "new-password"
        assert (
            client.post(
                f"/api/auth/{action_path}", json=payload, headers=csrf
            ).status_code
            == 204
        )

    delivered = outbox(settings)
    assert (delivered.status, delivered.attempts) == ("sent", 1)
    assert delivered.sent_at is not None
    assert token not in str(delivered.context)
    with Session(db.create_db_engine(settings.db_url)) as session:
        stored = session.scalars(select(EmailToken)).one()
        assert stored.token_hash == auth.token_hash(token)


@pytest.mark.parametrize(
    "template", ["order_received", "order_approved", "order_rejected"]
)
def test_order_templates(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path, template: str
) -> None:
    queue_order(settings, template)
    assert process(settings, tmp_path / "mail.lock")
    sender, recipient, message = smtp.attempts.get_nowait()
    assert (sender, recipient) == ("<no-reply@example.test>", "<client@example.test>")
    assert message.get_content_type() == "multipart/alternative"
    status = template.removeprefix("order_")
    assert status in message["Subject"]
    text = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    assert "hosted.example.test" in text and "hosted.example.test" in html
    assert "<Client & Co>" in text and "&lt;Client &amp; Co&gt;" in html
    if template == "order_approved":
        assert f"https://{settings.panel_domain}/" in text
        assert f'href="https://{settings.panel_domain}/"' in html
        assert "untrusted.example.test" not in text + html


def test_worker_continues_after_recipient_charset_error(
    settings: Settings, smtp: FakeSMTP, monkeypatch: pytest.MonkeyPatch
) -> None:
    invalid_recipient = "invalid-recipient"

    def parse_address(*, addr_spec: str) -> Address:
        if addr_spec == invalid_recipient:
            raise CharsetError("private parser details")
        return Address(addr_spec=addr_spec)

    monkeypatch.setattr(mailer, "Address", parse_address)
    queue_order(settings, recipient=invalid_recipient)
    queue_order(settings)

    with TestClient(create_app(settings)):
        _, recipient, _ = smtp.attempts.get(timeout=5)
        assert recipient == "<client@example.test>"

    with Session(db.create_db_engine(settings.db_url)) as session:
        failed, sent = session.scalars(select(OutboxEmail).order_by(OutboxEmail.id))
        assert (failed.status, failed.attempts) == ("failed", 1)
        assert failed.last_error == "Recipient must be a single email address."
        assert failed.next_attempt_at is None and failed.sent_at is None
        assert (sent.status, sent.attempts) == ("sent", 1)
        assert sent.sent_at is not None
    assert smtp.attempts.empty()


def test_worker_reschedules_unexpected_delivery_error(
    settings: Settings, smtp: FakeSMTP, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue_order(settings, recipient="first@example.test")
    queue_order(settings)
    send = mailer._send

    def fail_first(host: str, port: int, message: EmailMessage) -> None:
        if str(message["To"]) == "first@example.test":
            raise UnicodeError("private header details")
        send(host, port, message)

    monkeypatch.setattr(mailer, "_send", fail_first)
    with TestClient(create_app(settings)):
        _, recipient, _ = smtp.attempts.get(timeout=5)
        assert recipient == "<client@example.test>"

    with Session(db.create_db_engine(settings.db_url)) as session:
        queued, sent = session.scalars(select(OutboxEmail).order_by(OutboxEmail.id))
        assert (queued.status, queued.attempts) == ("queued", 1)
        assert queued.last_error == "Unexpected email delivery error."
        assert queued.next_attempt_at is not None
        assert sent.status == "sent"


def test_api_restarts_mail_worker_after_unexpected_exit(
    settings: Settings,
    smtp: FakeSMTP,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    run_worker = mailer.run_worker
    starts = 0

    async def unstable_worker(
        engine: Engine, path: Path, config: Settings, stop: asyncio.Event
    ) -> None:
        nonlocal starts
        starts += 1
        if starts == 1:
            return
        if starts == 2:
            raise RuntimeError("unexpected failure")
        await run_worker(engine, path, config, stop)

    monkeypatch.setattr(mailer, "run_worker", unstable_worker)
    monkeypatch.setattr(mailer, "POLL_INTERVAL", 0.01)
    queue_order(settings)
    with TestClient(create_app(settings)):
        smtp.attempts.get(timeout=5)
    assert starts == 3
    assert "Mail worker exited unexpectedly" in caplog.text
    assert "Mail worker crashed (RuntimeError)" in caplog.text
    assert outbox(settings).status == "sent"


def test_worker_cancellation_propagates(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def cancel_worker(
        engine: Engine, path: Path, config: Settings, stop: asyncio.Event
    ) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(mailer, "run_worker", cancel_worker)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            mailer.supervise_worker(
                db.create_db_engine(settings.db_url),
                db.db_path(settings.db_url),
                settings,
                asyncio.Event(),
            )
        )


@pytest.mark.parametrize(
    ("overrides", "error"),
    [
        ({"smtp_host": ""}, "LPANEL_SMTP_HOST"),
        ({"smtp_host": " \t"}, "LPANEL_SMTP_HOST"),
        ({"smtp_host": "a" * 64 + ".example.test"}, "LPANEL_SMTP_HOST"),
        ({"smtp_host": "relay☃.example.test"}, "LPANEL_SMTP_HOST"),
        ({"smtp_port": 0}, "LPANEL_SMTP_PORT"),
        ({"smtp_port": -1}, "LPANEL_SMTP_PORT"),
        ({"smtp_port": 65536}, "LPANEL_SMTP_PORT"),
        ({"smtp_from": "invalid-sender"}, "LPANEL_SMTP_FROM"),
        ({"smtp_from": ""}, "LPANEL_SMTP_FROM"),
    ],
)
def test_invalid_relay_settings_preserve_queued_mail(
    settings: Settings,
    smtp: FakeSMTP,
    caplog: pytest.LogCaptureFixture,
    overrides: dict[str, str | int],
    error: str,
) -> None:
    queue_order(settings)
    invalid = settings.model_copy(update=overrides)
    database_path = db.db_path(settings.db_url)
    lock_path = database_path.with_name(f"{database_path.name}.mail")

    async def run_worker() -> None:
        await asyncio.wait_for(
            mailer.supervise_worker(
                db.create_db_engine(settings.db_url),
                database_path,
                invalid,
                asyncio.Event(),
            ),
            timeout=5,
        )

    asyncio.run(run_worker())
    assert error in caplog.text
    email = outbox(settings)
    assert (email.status, email.attempts) == ("queued", 0)
    assert email.last_error is None and email.next_attempt_at is None
    assert smtp.attempts.empty()
    assert not lock_path.exists()

    assert process(settings, lock_path)
    email = outbox(settings)
    assert (email.status, email.attempts) == ("sent", 1)
    assert smtp.attempts.qsize() == 1


@pytest.mark.parametrize("failures", [2, 5])
def test_retry_schedule_is_persisted_and_capped(
    settings: Settings,
    smtp: FakeSMTP,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failures: int,
) -> None:
    smtp.replies.extend([b"451 private-smtp-details"] * failures)
    lock_path = tmp_path / "mail.lock"
    now = datetime(2026, 1, 1)
    monkeypatch.setattr(mailer, "utcnow", lambda: now)
    queue_order(settings)

    for attempt, delay in enumerate((60, 120, 240, 480, None)[:failures], 1):
        assert process(settings, lock_path)
        email = outbox(settings)
        assert email.attempts == attempt
        assert email.sent_at is None
        assert email.last_error == "SMTP relay returned status 451."
        if delay is None:
            assert email.status == "failed"
            assert email.next_attempt_at is None
        else:
            assert email.status == "queued"
            assert email.next_attempt_at == now + timedelta(seconds=delay)
            now = email.next_attempt_at - timedelta(microseconds=1)
            assert not process(settings, lock_path)
            now = email.next_attempt_at

    if failures == 2:
        assert process(settings, lock_path)
        email = outbox(settings)
        assert (email.status, email.attempts, email.sent_at) == ("sent", 3, now)
        assert email.last_error is None and email.next_attempt_at is None
        failures += 1
    assert not process(settings, lock_path)
    assert smtp.attempts.qsize() == failures


@pytest.mark.parametrize("attempts", [1, 5])
def test_interrupted_delivery_is_recovered_only_after_releasing_lock(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path, attempts: int
) -> None:
    lock_path = tmp_path / "mail.lock"
    with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
        session.add(
            OutboxEmail(
                to="client@example.test",
                template="order_received",
                status="sending",
                attempts=attempts,
                context={"primary_domain": "hosted.example.test"},
            )
        )
    with lock_path.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert not process(settings, lock_path)
        assert outbox(settings).status == "sending"

    assert process(settings, lock_path)
    email = outbox(settings)
    assert email.attempts == attempts
    assert email.last_error == "Email delivery was interrupted."
    if attempts == 1:
        assert email.status == "queued"
        assert email.next_attempt_at is not None
    else:
        assert email.status == "failed"
        assert email.next_attempt_at is None
    assert smtp.attempts.empty()


def test_migrated_outbox_rows_are_immediately_eligible(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path
) -> None:
    with db.create_db_engine(settings.db_url, mode="rwc").begin() as connection:
        config = db.migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0003")
        connection.exec_driver_sql(
            'INSERT INTO outbox_emails ("to", template, context) VALUES (?, ?, ?)',
            (
                "client@example.test",
                "order_received",
                '{"primary_domain":"hosted.test"}',
            ),
        )
    db.migrate(settings.db_url)
    assert outbox(settings).next_attempt_at is None
    assert process(settings, tmp_path / "mail.lock")
    assert outbox(settings).status == "sent"
    assert smtp.attempts.qsize() == 1


def test_auth_mail_with_expired_token_is_not_sent(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path
) -> None:
    with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
        session.add(
            OutboxEmail(
                to="client@example.test",
                template="password_reset",
                context={
                    "token_nonce": "secret-nonce",
                    "expires_at": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
                    "panel_url": f"https://{settings.panel_domain}",
                },
            )
        )
    assert process(settings, tmp_path / "mail.lock")
    email = outbox(settings)
    assert email.status == "failed"
    assert email.last_error == "Email token expired before delivery."
    assert smtp.attempts.empty()


def test_mail_test_cli_reports_relay_result(
    smtp: FakeSMTP, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    panel_config = tmp_path / "lpanel.conf"
    panel_config.write_text(
        f'LPANEL_SMTP_PORT="{smtp.server_address[1]}"\n'
        'LPANEL_SMTP_FROM="no-reply@example.test"\n'
    )
    monkeypatch.setitem(cli.MailCommandSettings.model_config, "env_file", panel_config)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setenv("LPANEL_SMTP_HOST", "127.0.0.1")
    runner = CliRunner()
    args = ["mail", "test", "--to", "admin@example.test"]
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    assert "accepted by the SMTP relay" in result.stdout
    sender, recipient, message = smtp.attempts.get_nowait()
    assert (sender, recipient) == ("<no-reply@example.test>", "<admin@example.test>")
    assert message["Subject"] == "Lpanel test email"

    smtp.replies.append(b"554 private-smtp-details")
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 1
    assert "status 554" in result.stderr
    assert "private-smtp-details" not in result.output
    smtp.attempts.get_nowait()

    invalid = runner.invoke(cli.app, [*args[:-1], "a@b.test\r\nBcc: c@d.test"])
    assert invalid.exit_code == 1
    assert "single email address" in invalid.stderr
    assert smtp.attempts.empty()
