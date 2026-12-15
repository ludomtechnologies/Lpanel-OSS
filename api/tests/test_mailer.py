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
from sqlalchemy import Engine, event, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from lpanel import cli, db
from lpanel.config import Settings
from lpanel.main import create_app
from lpanel.models import (
    AccountInvitation,
    EmailToken,
    Order,
    OutboxEmail,
    Plan,
    Setting,
    User,
)
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import auth, mailer, orders, plans
from lpanel.services.admin import create_admin


class FakeSMTP(socketserver.TCPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), SMTPHandler)
        self.attempts: Queue[tuple[str, str, EmailMessage]] = Queue()
        self.replies: deque[bytes] = deque()
        self.smtputf8 = False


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
                    if self.server.smtputf8:
                        self.respond(b"250-fake.smtp\r\n250-8BITMIME\r\n250 SMTPUTF8")
                    else:
                        self.respond(b"250 fake.smtp")
                case b"MAIL":
                    sender = data.decode().removeprefix("FROM:")
                    self.respond(b"250 Sender accepted")
                case b"RCPT":
                    recipient = data.decode().removeprefix("TO:")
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


def queue_invitation(
    session: Session, settings: Settings, inviter: User, address: str
) -> None:
    digest, expires = auth.queue_token_message(
        session,
        settings,
        address,
        settings.panel_domain,
        "verify",
        {
            "invitation": True,
            "reseller_invitation": False,
            "reseller_name": inviter.name,
        },
    )
    session.add(
        AccountInvitation(
            invited_by=inviter.id,
            email=address,
            name="Invited client",
            token_hash=digest,
            expires_at=expires,
        )
    )


def test_authentication_mail_has_priority_over_signup_and_order_mail(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path
) -> None:
    queue_order(settings)
    with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
        inviter = User(
            role="reseller",
            email="reseller@example.test",
            name="Hosting Co",
            password_hash="unused",
        )
        session.add(inviter)
        session.flush()
        for number in range(mailer.INVITATION_QUEUE_LIMIT):
            queue_invitation(
                session, settings, inviter, f"invite-{number}@example.test"
            )
        for address, purpose, context in [
            ("signup@example.test", "verify", {"signup": True}),
            ("reset@example.test", "reset", {}),
            ("verify@example.test", "verify", {}),
        ]:
            auth.queue_token_message(
                session, settings, address, settings.panel_domain, purpose, context
            )

    for expected in (
        "reset@example.test",
        "verify@example.test",
        "client@example.test",
        "signup@example.test",
        "invite-0@example.test",
    ):
        assert process(settings, tmp_path / "mail.lock")
        _, _, message = smtp.attempts.get_nowait()
        assert message["To"] == expected
    assert "client managed by Hosting Co" in message.get_body(("plain",)).get_content()


@pytest.mark.parametrize(
    ("role", "request_path", "action_path"),
    [
        ("client", "request-verification", "verify-email"),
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
        with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
            session.add(Setting(key="brand_name", value="Northstar & Co"))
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
        brand = "Northstar & Co" if role == "admin" else "LUDOM PANEL"
        assert brand in message["Subject"] and brand in text
        assert ("Northstar &amp; Co" if role == "admin" else brand) in html
        link = next(line for line in text.splitlines() if line.startswith("https://"))
        assert f'href="{link}"' in html
        assert ("administrator" if role == "admin" else "&lt;User&gt;") in html
        if role == "client":
            assert "set your password" in text and "set your password" in html
        url = urlsplit(link)
        assert (url.scheme, url.netloc, url.path, url.query) == (
            "https",
            domain,
            f"/{action_path}",
            "",
        )
        [token] = parse_qs(url.fragment)["token"]
        payload = {"token": token, "password": "new-password"}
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


@pytest.mark.parametrize("confirm_only", [False, True])
def test_signup_mail_identifies_order_and_confirmation_action(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path, confirm_only: bool
) -> None:
    email = "client@example.test"
    domain = "hosted.example.test"
    with Session(db.create_db_engine(settings.db_url)) as session:
        with session.begin():
            plan = Plan(
                slug="starter",
                name="Starter",
                description="",
                price_cents=0,
                currency="USD",
                period="monthly",
                disk_mb=500,
                bandwidth_gb=4,
                max_sites=1,
                max_databases=0,
                is_public=True,
            )
            session.add(plan)
            if confirm_only:
                user = User(
                    email=email,
                    name="Client",
                    password_hash="unused",
                    role="client",
                    email_verified_at=auth.utcnow(),
                )
                session.add(user)
                session.flush()
                session.add(
                    Order(
                        user_id=user.id,
                        plan_id=plan.id,
                        plan_snapshot=plans.PlanSnapshot.model_validate(
                            plan
                        ).model_dump(),
                        primary_domain=domain,
                        status="rejected",
                    )
                )
        orders.signup(
            session,
            settings,
            name="Client",
            email=email,
            plan_slug="starter",
            plan_revision=None,
            domain=domain,
            honeypot="",
            ip="192.0.2.1",
        )
    assert process(settings, tmp_path / "mail.lock")
    _, _, message = smtp.attempts.get_nowait()
    text = message.get_body(preferencelist=("plain",)).get_content()
    html = message.get_body(preferencelist=("html",)).get_content()
    for body in (text, html):
        assert f"Domain: {domain}" in body
        assert "Plan: Starter (starter)" in body
        assert ("set your password" in body) is not confirm_only
    action = "confirm-order" if confirm_only else "verify-email"
    link = next(line for line in text.splitlines() if line.startswith("https://"))
    assert link.startswith(f"https://{settings.panel_domain}/{action}#signup=")
    assert f'href="{link}"' in html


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


@pytest.mark.parametrize("supports_smtputf8", [True, False])
def test_password_reset_for_legacy_international_mailbox(
    settings: Settings, tmp_path: Path, smtp: FakeSMTP, supports_smtputf8: bool
) -> None:
    smtp.smtputf8 = supports_smtputf8
    address = "élise@example.test"
    create_admin(settings.db_url, "admin", "old@example.test", "old-password")
    with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
        session.execute(
            update(User).where(User.username == "admin").values(email=address)
        )

    client = TestClient(
        create_app(settings), base_url=f"https://{settings.admin_domain}"
    )
    headers = {CSRF_HEADER: client.get("/api/auth/csrf").json()["csrf_token"]}
    assert (
        client.post(
            "/api/auth/forgot-password", json={"email": address}, headers=headers
        ).status_code
        == 202
    )
    assert process(settings, tmp_path / "mail.lock")
    if not supports_smtputf8:
        assert smtp.attempts.empty()
        assert outbox(settings).status == "queued"
        assert (
            outbox(settings).last_error == "Could not deliver mail to the SMTP relay."
        )
        return

    sender, recipient, message = smtp.attempts.get_nowait()
    assert " SMTPUTF8" in sender
    assert recipient == f"<{address}>"
    token_url = next(
        line
        for line in message.get_body(preferencelist=("plain",))
        .get_content()
        .splitlines()
        if line.startswith("https://")
    )
    (token,) = parse_qs(urlsplit(token_url).fragment)["token"]
    assert (
        client.post(
            "/api/auth/reset-password",
            json={"token": token, "password": "new-password"},
            headers=headers,
        ).status_code
        == 204
    )
    assert outbox(settings).status == "sent"


@pytest.mark.parametrize(
    ("invitation", "exhaust_retries"), [(False, False), (True, False), (True, True)]
)
def test_accepted_mail_is_not_resent_when_retrying_its_outcome_write(
    settings: Settings,
    tmp_path: Path,
    smtp: FakeSMTP,
    monkeypatch: pytest.MonkeyPatch,
    invitation: bool,
    exhaust_retries: bool,
) -> None:
    engine = db.create_db_engine(settings.db_url)
    if invitation:
        with Session(engine) as session, session.begin():
            reseller = User(
                role="reseller",
                email="reseller@example.test",
                name="Hosting Co",
                password_hash="unused",
            )
            session.add(reseller)
            session.flush()
            queue_invitation(session, settings, reseller, "invited@example.test")
    else:
        queue_order(settings)
    lock_path = tmp_path / "mail.lock"
    writes = 0

    @event.listens_for(engine, "before_cursor_execute")
    def interrupt_first_outcome(
        _connection, _cursor, statement, parameters, _context, _executemany
    ):
        nonlocal writes
        if statement.startswith("UPDATE outbox_emails") and "sent" in parameters:
            writes += 1
            if exhaust_retries or writes == 1:
                raise OperationalError(
                    statement, parameters, OSError("transient write failure")
                )

    def check_worker_lock(_delay: float) -> None:
        assert not process(settings, lock_path)

    monkeypatch.setattr(mailer, "sleep", check_worker_lock)
    if exhaust_retries:
        with pytest.raises(OperationalError, match="transient write failure"):
            mailer.process_next(engine, settings, lock_path)
        assert writes == mailer.OUTCOME_WRITE_ATTEMPTS
        assert outbox(settings).status == "sending"
        assert mailer.process_next(engine, settings, lock_path)
        assert outbox(settings).status == "failed"
    else:
        assert mailer.process_next(engine, settings, lock_path)
        assert writes == 2
        assert outbox(settings).status == "sent"
    assert outbox(settings).attempts == 1
    assert not mailer.process_next(engine, settings, lock_path)
    assert smtp.attempts.qsize() == 1


def test_mail_outcome_uses_a_short_busy_timeout_under_write_contention(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue_order(settings)
    engine = db.create_db_engine(settings.db_url)
    lock_path = tmp_path / "mail.lock"
    monkeypatch.setattr(mailer, "OUTCOME_WRITE_BUDGET", 0.2)
    send = mailer._send
    busy_timeouts = []

    @event.listens_for(engine, "connect")
    def shorten_default_timeout(connection, _record) -> None:
        connection.execute("PRAGMA busy_timeout = 250").close()

    @event.listens_for(engine, "before_cursor_execute")
    def record_timeout(_connection, _cursor, statement, *_args) -> None:
        if statement.startswith("PRAGMA busy_timeout ="):
            busy_timeouts.append(int(statement.rsplit(" ", 1)[-1]))

    with Session(engine) as competing_writer:
        transaction = competing_writer.begin()

        def deliver_then_lock(host: str, port: int, message: EmailMessage) -> None:
            send(host, port, message)
            competing_writer.connection(
                execution_options={"sqlite_begin_immediate": True}
            )

        monkeypatch.setattr(mailer, "_send", deliver_then_lock)
        with pytest.raises(OperationalError, match="database is locked"):
            mailer.process_next(engine, settings, lock_path)
        transaction.rollback()

    assert outbox(settings).status == "sending"
    assert smtp.attempts.qsize() == 1
    assert busy_timeouts and all(0 <= timeout <= 100 for timeout in busy_timeouts)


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
        ({"smtp_from": "sender@"}, "LPANEL_SMTP_FROM"),
        ({"smtp_from": "séndér@example.test"}, "LPANEL_SMTP_FROM"),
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

    class FailOnWait(asyncio.Event):
        async def wait(self) -> bool:
            pytest.fail("Invalid relay settings must disable the worker before a retry")

    asyncio.run(
        mailer.supervise_worker(
            db.create_db_engine(settings.db_url), database_path, invalid, FailOnWait()
        )
    )
    assert any(
        record.message.startswith("Mail worker disabled: ") and error in record.message
        for record in caplog.records
    )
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
    with db.migration_transaction(db.create_db_engine(settings.db_url)) as connection:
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
        'LPANEL_SMTP_HOST="127.0.0.1"\n'
        'LPANEL_SMTP_FROM="no-reply@example.test"\n'
    )
    (tmp_path / "secrets.env").touch()
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", tmp_path)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    runner = CliRunner()
    args = ["mail", "test", "--to", "admin@example.test"]
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    assert "accepted by the SMTP relay" in result.stdout
    sender, recipient, message = smtp.attempts.get_nowait()
    assert (sender, recipient) == ("<no-reply@example.test>", "<admin@example.test>")
    assert message["Subject"] == "LUDOM PANEL test email"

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

    (tmp_path / "secrets.env").write_text("LPANEL_SMTP_FROM=override@example.test\n")
    assert runner.invoke(cli.app, args).exit_code == 0
    assert smtp.attempts.get_nowait()[0] == "<override@example.test>"


@pytest.mark.parametrize(
    ("template", "phrase"),
    [
        ("disk_quota_exceeded", "is over its"),
        ("disk_quota_recovered", "is back within its"),
    ],
)
def test_delivers_disk_quota_alert(
    settings: Settings, smtp: FakeSMTP, tmp_path: Path, template: str, phrase: str
) -> None:
    with Session(db.create_db_engine(settings.db_url)) as session, session.begin():
        session.add(
            OutboxEmail(
                to="operator@example.test",
                template=template,
                context={"username": "alice", "disk_mb": 512},
            )
        )

    assert process(settings, tmp_path / "mailer.lock")
    _, recipient, message = smtp.attempts.get_nowait()
    assert recipient == "<operator@example.test>"
    for subtype in ("plain", "html"):
        body = message.get_body(preferencelist=(subtype,))
        assert body is not None
        assert f"alice {phrase} 512 MiB disk quota" in body.get_content()
    assert outbox(settings).status == "sent"
