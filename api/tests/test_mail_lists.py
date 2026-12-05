import asyncio
import fcntl
import os
import smtplib
import sys
from collections.abc import Sequence
from email import policy
from email.parser import BytesParser
from io import BytesIO, TextIOWrapper
from pathlib import Path

import pytest
import test_client_api
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_mail_hosting import (
    ADMIN_MAIL,
    ADMIN_ORIGIN,
    EMPTY,
    MAIL,
    authorize,
)

from lpanel import mail_admission, mail_list_pipe
from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.models import AuditLog, MailListMember, MailListPost, MailSettings, Site
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import jobs, mail, mail_lists, mailer

client_app = test_client_api.app

LIST = f"{MAIL}/2/lists/news"
CONFIRM = "/api/auth/confirm-mail-list"
QUEUE_ID = "ABC12345"
RAW = (
    b"From: Untrusted <poster@example.org>\r\n"
    b"Bcc: copy@example.org\r\n"
    b"Subject: June news\r\n"
    b"Content-Type: text/plain; charset=UTF-8\r\n\r\n"
    b"This is the post.\r\n"
)


@pytest.fixture(autouse=True)
def mail_enabled(client_app: FastAPI) -> None:
    client_app.state.settings.mail_hosting = True


def publish(client_app: FastAPI, fake_agent: FakeAgent, revision: int) -> None:
    async def apply() -> None:
        async with fake_agent.serve():
            engine = client_app.state.db
            job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
            assert job is not None
            fake_agent.queue_result({"revision": revision})
            outcome = await mail.apply(
                engine,
                AgentClient(fake_agent.socket_path),
                client_app.state.license.require_active,
                job,
            )
            assert outcome.error is None, outcome.error
            jobs.finish_job(engine, job.id, outcome)

    asyncio.run(apply())


def test_invitation_moderation_and_list_removal(
    client_app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    authorize(client_app)
    invited: dict[str, str] = {}
    delivered: list[tuple[Sequence[str], bytes]] = []

    def capture(_: Settings, address: str, list_address: str, url: str) -> None:
        assert list_address == "news@bob.example.test"
        assert url.startswith(f"{ORIGIN}/confirm-mail-list#token=")
        invited[address] = url.split("#token=")[1]

    def submit(addresses: Sequence[str], raw: bytes) -> mail_lists.Submission:
        delivered.append((addresses, raw))
        return mail_lists.Submission("submitted", ("Refused@example.org",))

    monkeypatch.setattr(mailer, "send_list_invitation", capture)
    monkeypatch.setattr(mail_lists, "_submit", submit)
    bob = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    alice = TestClient(client_app, base_url=ORIGIN, headers=headers("alice"))
    visitor = TestClient(client_app, base_url=ORIGIN)
    edit = {**EMPTY, "revision": 0, "lists": ["news"]}
    assert bob.put(f"{MAIL}/2", json=edit).status_code == 202
    assert bob.get(LIST).status_code == 404
    draft = bob.get(MAIL).json()["domains"][0]
    assert draft["lists"] == ["news"] and draft["published_lists"] == []
    with Session(client_app.state.db) as db:
        config = db.get(MailSettings, 2)
        assert config is not None
        item = mail.MailConfig.model_validate(config.config).lists[0]
        address = f"{item.generation}-{item.id}@{mail.LIST_DOMAIN}"
        with pytest.raises(mail_lists.DeliveryDeferred):
            mail_lists.receive(db, address, QUEUE_ID)
    publish(client_app, fake_agent, 1)
    assert fake_agent.calls[-1]["params"]["lists"] == [item.model_dump()]
    assert bob.get(LIST).json() == {"members": [], "posts": []}
    assert alice.get(LIST).status_code == 404
    assert (
        alice.post(
            f"{LIST}/members", json={"address": "foreign@example.org"}
        ).status_code
        == 404
    )

    for member in (
        "Confirmed@example.org",
        "Refused@example.org",
        "pending@example.org",
    ):
        assert bob.post(f"{LIST}/members", json={"address": member}).status_code == 204
    token = invited["Confirmed@example.org"]
    with Session(client_app.state.db) as db:
        stored = list(db.scalars(select(MailListMember.token_digest)))
        assert token not in stored and all(
            value and len(value) == 64 for value in stored
        )
    assert visitor.post(CONFIRM, json={"token": token}).status_code == 403
    csrf = visitor.get("/api/auth/csrf").json()["csrf_token"]
    wrong_host = TestClient(client_app, base_url=ADMIN_ORIGIN)
    wrong_csrf = wrong_host.get("/api/auth/csrf").json()["csrf_token"]
    assert (
        wrong_host.post(
            CONFIRM,
            json={"token": token},
            headers={CSRF_HEADER: wrong_csrf},
        ).status_code
        == 403
    )
    assert (
        visitor.post(
            CONFIRM, json={"token": token}, headers={CSRF_HEADER: csrf}
        ).status_code
        == 204
    )
    assert (
        visitor.post(
            CONFIRM, json={"token": token}, headers={CSRF_HEADER: csrf}
        ).status_code
        == 400
    )
    assert (
        visitor.post(
            CONFIRM,
            json={"token": invited["Refused@example.org"]},
            headers={CSRF_HEADER: csrf},
        ).status_code
        == 204
    )

    with Session(client_app.state.db) as db:
        db.rollback()
        mail_lists.reserve(db, {address}, QUEUE_ID, RAW)
        mail_lists.receive(db, address, QUEUE_ID)
        mail_lists.receive(db, address, QUEUE_ID)
        assert list(db.scalars(select(MailListPost.queue_id))) == [QUEUE_ID]
    assert not delivered
    post = f"{LIST}/posts/{QUEUE_ID}"
    assert alice.get(post).status_code == 404
    assert alice.get(f"{post}/download").status_code == 404
    assert alice.post(post, json={"action": "approve"}).status_code == 404
    assert bob.get(post).json() == {"text": "This is the post.\n"}
    assert bob.get(f"{post}/download").content == RAW
    approved = bob.post(post, json={"action": "approve"})
    assert approved.status_code == 200
    assert approved.json() == {"refused_members": ["Refused@example.org"]}
    assert bob.post(post, json={"action": "approve"}).status_code == 404
    assert len(delivered) == 1
    recipients, message = delivered[0]
    assert set(recipients) == {"Confirmed@example.org", "Refused@example.org"}
    parsed = BytesParser(policy=policy.default).parsebytes(message)
    assert parsed["From"] == "news@bob.example.test"
    assert parsed["Bcc"] is None
    assert parsed["List-Id"] == "<news.bob.example.test>"
    with Session(client_app.state.db) as db:
        with pytest.raises(mail_lists.BadPost, match="loop"):
            mail_lists.reserve(db, {address}, "LOOP123", message)
        assert list(db.scalars(select(MailListPost.queue_id))) == [QUEUE_ID]
    assert bob.get(LIST).json()["posts"] == []
    assert (
        bob.post(
            f"{LIST}/members/remove", json={"address": "Confirmed@example.org"}
        ).status_code
        == 204
    )
    assert (
        bob.put(f"{MAIL}/2", json={**edit, "revision": 1, "lists": []}).status_code
        == 202
    )
    assert bob.get(LIST).status_code == 200
    publish(client_app, fake_agent, 2)
    assert bob.get(LIST).status_code == 404
    with Session(client_app.state.db) as db:
        with pytest.raises(mail_lists.DeliveryDeferred):
            mail_lists.receive(db, address, "OLD1234")
        assert db.scalar(select(MailListMember)) is None
        assert db.scalar(select(MailListPost.state)) == "submitted"
        actions = list(db.scalars(select(AuditLog.action)))
        assert {
            "mail.list.invite",
            "mail.list.confirm",
            "mail.list.approve",
            "mail.list.remove",
        } <= set(actions)


def test_administrator_configures_split_delivery_and_client_cannot_replace_it(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    authorize(client_app)
    admin = TestClient(client_app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    bob = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    path = f"{ADMIN_MAIL}/2/split-delivery"
    change = {"revision": 0, "host": "Backup.example.org"}
    assert bob.put(path, json=change, headers=headers("admin")).status_code == 403
    assert (
        bob.put(
            f"{MAIL}/2",
            json={**EMPTY, **change, "split_delivery": "local.example.test"},
        ).status_code
        == 422
    )
    for invalid in (
        "127.0.0.1",
        "bob.example.test",
        "smtp.example.org]:25",
        "lpanel-list.invalid",
    ):
        assert admin.put(path, json={**change, "host": invalid}).status_code == 422
    assert admin.put(path, json=change).status_code == 202
    publish(client_app, fake_agent, 1)
    assert fake_agent.calls[-1]["params"]["split_delivery"] == "backup.example.org"
    assert bob.get(MAIL).json()["domains"][0]["split_delivery"] == "backup.example.org"
    assert (
        bob.put(
            f"{MAIL}/2", json={**EMPTY, "revision": 1, "catch_all": "x@example.org"}
        ).status_code
        == 422
    )
    assert (
        bob.put(
            f"{MAIL}/2", json={**EMPTY, "revision": 1, "lists": ["news"]}
        ).status_code
        == 202
    )
    publish(client_app, fake_agent, 2)
    assert fake_agent.calls[-1]["params"]["split_delivery"] == "backup.example.org"
    assert admin.put(path, json={"revision": 2, "host": None}).status_code == 202
    publish(client_app, fake_agent, 3)
    assert "split_delivery" not in fake_agent.calls[-1]["params"]
    assert bob.get(MAIL).json()["domains"][0]["published_lists"] == ["news"]


def test_reserved_list_domain_cannot_be_authorized(client_app: FastAPI) -> None:
    with Session(client_app.state.db) as db, db.begin():
        site = db.get(Site, 2)
        assert site is not None
        site.domain = mail.LIST_DOMAIN
    admin = TestClient(client_app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    response = admin.post(
        f"{ADMIN_MAIL}/2/authorize",
        json={"revision": 0, "confirm_local_delivery": True},
    )
    assert response.status_code == 409
    assert "reserved for mailing list delivery" in response.json()["detail"]


def test_rejections_are_rate_limited_and_all_refusals_are_reported(
    client_app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    authorize(client_app)
    bob = TestClient(client_app, base_url=ORIGIN, headers=headers("bob"))
    assert (
        bob.put(
            f"{MAIL}/2", json={**EMPTY, "revision": 0, "lists": ["news"]}
        ).status_code
        == 202
    )
    publish(client_app, fake_agent, 1)
    member = "refused@example.org"
    monkeypatch.setattr(
        mail_lists,
        "_submit",
        lambda *_: mail_lists.Submission("all_refused", (member,)),
    )
    monkeypatch.setitem(
        mail_lists.client_budgets.LIMITS, "mail_list_reject", ((60, 1),)
    )
    with Session(client_app.state.db) as db:
        record = db.get(MailSettings, 2)
        assert record is not None
        item = mail.PublishedMail.from_record(record).lists[0]
        address = f"{item.generation}-{item.id}@{mail.LIST_DOMAIN}"
        db.add(
            MailListMember(generation=item.generation, list_id=item.id, address=member)
        )
        db.commit()
        for queue_id in ("REJECT1", "REJECT2", "REFUSED"):
            mail_lists.reserve(db, {address}, queue_id, RAW)
            mail_lists.receive(db, address, queue_id)

    approval = bob.post(f"{LIST}/posts/REFUSED", json={"action": "approve"})
    assert approval.status_code == 409
    assert "accepted zero members" in approval.json()["detail"]
    assert member in approval.json()["detail"]
    assert "retry" not in approval.json()["detail"]
    assert bob.get(f"{LIST}/posts/REFUSED").status_code == 200
    assert (
        bob.post(f"{LIST}/posts/REJECT1", json={"action": "reject"}).status_code == 200
    )
    assert (
        bob.post(f"{LIST}/posts/REJECT2", json={"action": "reject"}).status_code == 429
    )
    with Session(client_app.state.db) as db:
        rejected = db.scalar(
            select(MailListPost).where(MailListPost.queue_id == "REJECT1")
        )
        assert (
            rejected is not None
            and rejected.state == "rejected"
            and rejected.message is None
        )
        assert list(
            db.scalars(
                select(AuditLog.action).where(AuditLog.action == "mail.list.reject")
            )
        ) == ["mail.list.reject"]


def test_submission_skips_permanent_refusals_and_fences_unknown_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    delivered: list[list[str]] = []
    disconnect = False

    class SMTP:
        def __init__(self, host: str, port: int, *, timeout: int) -> None:
            assert (host, port) == ("127.0.0.1", 25)
            self.accepted: list[str] = []

        def close(self) -> None:
            pass

        def ehlo_or_helo_if_needed(self) -> None:
            pass

        def mail(self, sender: str, options: Sequence[str]) -> tuple[int, bytes]:
            assert not sender
            return 250, b"OK"

        def rcpt(self, address: str) -> tuple[int, bytes]:
            if address == "refused@example.org":
                return 550, b"Refused"
            if address == "temporary@example.org":
                return 450, b"Try later"
            self.accepted.append(address)
            return 250, b"OK"

        def data(self, message: bytes) -> tuple[int, bytes]:
            assert message == RAW
            if disconnect:
                raise smtplib.SMTPServerDisconnected()
            delivered.append(self.accepted)
            return 250, b"Queued"

    monkeypatch.setattr(smtplib, "SMTP", SMTP)
    refused = "refused@example.org"
    first, last = "first@example.org", "last@example.org"
    assert mail_lists._submit([first, refused, last], RAW) == mail_lists.Submission(
        "submitted", (refused,)
    )
    assert mail_lists._submit([refused], RAW) == mail_lists.Submission(
        "all_refused", (refused,)
    )
    assert mail_lists._submit(
        [first, refused, "temporary@example.org"], RAW
    ) == mail_lists.Submission("pending", (refused,))
    disconnect = True
    assert mail_lists._submit([first, refused], RAW) == mail_lists.Submission(
        "uncertain", (refused,)
    )
    assert delivered == [[first, last]]


def milter_frame(command: bytes, payload: bytes = b"") -> bytes:
    return mail_admission.LENGTH.pack(len(command) + len(payload)) + command + payload


def milter_replies(
    routes: mail_admission.Routes,
    recipients: list[str],
    queue_id: str,
    *,
    body: bytes = b"This is the post.\r\n",
    local: bool = False,
) -> list[bytes]:
    frames = [
        milter_frame(b"O", mail_admission.OPTIONS.pack(6, 0, 0x1FFFFF)),
        milter_frame(b"M", b"<poster@example.org>\0"),
    ]
    for address in recipients:
        macros = f"R{{rcpt_addr}}\0{address}\0"
        if not local:
            macros += "{rcpt_mailer}\0virtual\0"
        frames.append(milter_frame(b"D", macros.encode()))
        frames.append(milter_frame(b"R", f"<{address}>\0".encode()))
    frames.extend((milter_frame(b"L", b"Subject\0June news\0"), milter_frame(b"N")))
    frames.extend(
        milter_frame(b"B", body[start : start + 64 * 1024])
        for start in range(0, len(body), 64 * 1024)
    )
    frames.extend(
        (
            milter_frame(b"D", f"Ei\0{queue_id}\0".encode()),
            milter_frame(b"E"),
            milter_frame(b"Q"),
        )
    )
    output = BytesIO()
    mail_admission.serve(
        BytesIO(b"".join(frames)),
        output,
        mail_admission.Admission(routes, "mail.panel.test"),
    )
    output.seek(0)
    replies = []
    while prefix := output.read(4):
        (length,) = mail_admission.LENGTH.unpack(prefix)
        replies.append(output.read(length))
    assert replies[0] == b"O" + mail_admission.OPTIONS.pack(6, 0, 0x703)
    return replies[1:]


@pytest.mark.parametrize(
    ("limit", "expected"),
    [
        ("MAX_PENDING_PER_LIST", mail_admission.FULL),
        ("MAX_PENDING_PER_ACCOUNT", mail_admission.FULL),
        ("MAX_INTAKE_PER_LIST_PER_MINUTE", mail_admission.RATE_LIMITED),
        ("MAX_INTAKE_PER_ACCOUNT_PER_MINUTE", mail_admission.RATE_LIMITED),
    ],
)
def test_smtp_admission_reserves_capacity_before_acceptance(
    client_app: FastAPI,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    limit: str,
    expected: bytes,
) -> None:
    with Session(client_app.state.db) as db, db.begin():
        db.add(Site(id=1, account_id=1, domain="alice.example.test", php_version="8.3"))
    for site_id, owner in ((2, "bob"), (1, "alice")):
        authorize(client_app, site_id)
        client = TestClient(client_app, base_url=ORIGIN, headers=headers(owner))
        assert (
            client.put(
                f"{MAIL}/{site_id}",
                json={**EMPTY, "revision": 0, "lists": ["news", "updates"]},
            ).status_code
            == 202
        )
        publish(client_app, fake_agent, 1)

    aliases = {}
    with Session(client_app.state.db) as db:
        for site_id in (1, 2):
            config = db.get(MailSettings, site_id)
            site = db.get(Site, site_id)
            assert config is not None and site is not None
            for item in mail.MailConfig.model_validate(config.config).lists:
                aliases[f"{item.local}@{site.domain}"] = (
                    f"{item.generation}-{item.id}@{mail.LIST_DOMAIN}"
                )

    monkeypatch.setattr(mail_lists, limit, 1)
    monkeypatch.setattr(mail_list_pipe, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(
        mail_list_pipe, "MAINTENANCE", tmp_path / "activation-maintenance.env"
    )
    monkeypatch.setattr(
        mail_list_pipe, "ProvisioningSettings", lambda: client_app.state.settings
    )
    monkeypatch.setattr(os, "geteuid", lambda: 100)
    bob = "news@bob.example.test"
    other = "updates@bob.example.test"
    alice = "news@alice.example.test"
    routes = mail_admission.Routes(aliases, {})

    if limit == "MAX_PENDING_PER_ACCOUNT":
        # The single SMTP transaction must reserve both slots or neither.
        assert (
            milter_replies(routes, [bob, other], "ATOMIC1")[-1] == mail_admission.FULL
        )
    assert (
        milter_replies(routes, ["news+tag@bob.example.test"], QUEUE_ID)[-1]
        == mail_admission.CONTINUE
    )
    target = bob if "_PER_LIST" in limit else other
    assert milter_replies(routes, [target], "OVERFLOW")[-1] == expected
    assert milter_replies(routes, [bob], QUEUE_ID)[-1] == mail_admission.CONTINUE
    assert (
        milter_replies(routes, [alice], "ALICE123", body=b"a" * mail_lists.MAX_MESSAGE)[
            -1
        ]
        == mail_admission.TOO_LARGE
    )
    assert (
        milter_replies(routes, [alice], "ALICE123", local=True)[-1]
        == mail_admission.CONTINUE
    )

    def run_pipe(recipient: str, queue_id: str) -> int:
        monkeypatch.setattr(
            sys,
            "argv",
            ["mail-list", aliases[recipient], "poster@example.org", queue_id],
        )
        monkeypatch.setattr(sys, "stdin", TextIOWrapper(BytesIO(RAW)))
        return mail_list_pipe.main()

    assert run_pipe(target, "OVERFLOW") == os.EX_TEMPFAIL
    assert run_pipe(bob, QUEUE_ID) == os.EX_OK
    assert run_pipe(bob, QUEUE_ID) == os.EX_OK
    assert run_pipe(alice, "ALICE123") == os.EX_OK
    with Session(client_app.state.db) as db, db.begin():
        assert set(db.scalars(select(MailListPost.queue_id))) == {QUEUE_ID, "ALICE123"}
        assert set(db.scalars(select(MailListPost.state))) == {"pending"}
        post = db.scalar(select(MailListPost).where(MailListPost.queue_id == QUEUE_ID))
        assert post is not None
        post.state = "rejected"
        post.message = None
        now = post.received_at
        post.received_at = now - mail_lists.REJECTED_RETENTION
        db.add_all(
            MailListPost(
                generation=post.generation,
                list_id=post.list_id,
                queue_id=f"OLD{index:04d}",
                received_at=now - mail_lists.POST_LIFETIME,
                subject="expired but retained",
                state="pending",
                message=RAW,
            )
            for index in range(512)
        )
    assert milter_replies(routes, [target], "AFTERREJECT")[-1] == mail_admission.FULL
    mail_lists.purge_posts(client_app.state.db)
    assert (
        milter_replies(routes, [target], "AFTERREJECT")[-1] == mail_admission.CONTINUE
    )
    assert run_pipe(target, "AFTERREJECT") == os.EX_OK


@pytest.mark.parametrize(
    ("secondary_status", "expected"),
    [
        (250, mail_admission.CONTINUE),
        (550, mail_admission.NO_RECIPIENT),
        (450, mail_admission.TEMPFAIL),
        (252, mail_admission.TEMPFAIL),
    ],
)
def test_split_recipient_is_verified_at_rcpt(
    client_app: FastAPI,
    fake_agent: FakeAgent,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    secondary_status: int,
    expected: bytes,
) -> None:
    attempts: list[str] = []

    class SMTP:
        def __init__(
            self, host: str, port: int, *, local_hostname: str, timeout: int
        ) -> None:
            assert (host, port, local_hostname, timeout) == (
                "secondary.example.net",
                25,
                "mail.panel.test",
                3,
            )

        def close(self) -> None:
            pass

        def ehlo_or_helo_if_needed(self) -> None:
            pass

        def has_extn(self, name: str) -> bool:
            return False

        def mail(self, sender: str, options: Sequence[str]) -> tuple[int, bytes]:
            assert sender == "lpanel-split-probe@mail.panel.test" and not options
            return 250, b"OK"

        def docmd(self, command: str, argument: str) -> tuple[int, bytes]:
            assert (
                command == "RCPT"
                and argument.startswith("TO:<")
                and argument.endswith(">")
            )
            attempts.append(argument[4:-1])
            return secondary_status, b"Secondary result"

    authorize(client_app)
    monkeypatch.setattr(mail_list_pipe, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(
        mail_list_pipe, "MAINTENANCE", tmp_path / "activation-maintenance.env"
    )
    monkeypatch.setattr(
        mail_list_pipe, "ProvisioningSettings", lambda: client_app.state.settings
    )
    monkeypatch.setattr(smtplib, "SMTP", SMTP)
    admin = TestClient(client_app, base_url=ADMIN_ORIGIN, headers=headers("admin"))
    assert (
        admin.put(
            f"{ADMIN_MAIL}/2/split-delivery",
            json={"revision": 0, "host": "secondary.example.net"},
        ).status_code
        == 202
    )
    routes = mail_admission.Routes(
        {
            "inbox@bob.example.test": "inbox@bob.example.test",
            "alias@elsewhere.test": "remote@bob.example.test",
        },
        {"bob.example.test": "secondary.example.net"},
    )
    admission = mail_admission.Admission(routes, "mail.panel.test")

    def rcpt(address: str) -> bytes | None:
        admission.event(b"D", b"R{rcpt_mailer}\0smtp\0")
        return admission.event(b"R", f"<{address}>\0".encode())

    assert rcpt("remote@bob.example.test") == mail_admission.TEMPFAIL
    assert not attempts
    publish(client_app, fake_agent, 1)
    assert admission.event(b"M", b"<forged@example.org>\0") == mail_admission.CONTINUE
    assert rcpt("Inbox+tag@bob.example.test") == mail_admission.CONTINUE
    assert rcpt("alias@elsewhere.test") == expected
    assert rcpt("other@BOB.example.test") == expected
    assert attempts == ["remote@bob.example.test", "other@BOB.example.test"]
    assert (
        admission.event(b"M", b"<lpanel-split-probe@mail.panel.test>\0")
        == mail_admission.CONTINUE
    )
    assert rcpt("remote@bob.example.test") == mail_admission.TEMPFAIL
    assert len(attempts) == 2
    assert rcpt("21-id@lpanel-list.invalid") == mail_admission.PRIVATE_RECIPIENT
    replies = milter_replies(routes, ["remote@bob.example.test"], QUEUE_ID, local=True)
    assert replies[1] == mail_admission.CONTINUE
    assert replies[-1] == expected
    assert attempts[-1] == "remote@bob.example.test"


def test_postfix_defers_while_database_switch_is_locked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flag = tmp_path / "activation-maintenance.env"
    monkeypatch.setattr(mail_list_pipe, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(mail_list_pipe, "MAINTENANCE", flag)
    monkeypatch.setattr(os, "geteuid", lambda: 100)
    monkeypatch.setattr(sys, "argv", ["mail-list", "recipient", "sender", QUEUE_ID])
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(BytesIO(RAW)))
    lock = os.open(tmp_path, os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert mail_list_pipe.main() == os.EX_TEMPFAIL
    finally:
        os.close(lock)
    flag.touch()
    assert mail_list_pipe.main() == os.EX_TEMPFAIL
