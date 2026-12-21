import asyncio
import json
import runpy
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from threading import Barrier
from time import time
from typing import Self

import pytest
from conftest import FakeAgent
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel import mail_list_pipe
from lpanel import mail_submission as submission
from lpanel.agent import AgentClient
from lpanel.db import create_db_engine
from lpanel.mail_admission import FULL, LENGTH, OPTIONS, Routes, serve
from lpanel.models import (
    Account,
    Base,
    MailListPost,
    MailSubmissionReservation,
    MailSubmissionUsage,
    MailTrackingOwnership,
    Plan,
    Site,
    User,
)
from lpanel.services import mail_lists
from lpanel.services.mail_submission import reconcile, settle

GENERATION = "a" * 64
LOGIN = "box@example.test"
ALIAS = "alias@other.test"
OTHER = "owner@tenant.test"


@pytest.fixture
def policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[str], None]]:
    engine = create_db_engine(f"sqlite:///{tmp_path / 'policy.db'}", mode="rwc")
    Base.metadata.create_all(engine)
    active = tmp_path / "active.json"

    @contextmanager
    def session(*, allow_disabled: bool = False) -> Iterator[Session]:
        with Session(engine) as db:
            yield db

    def publish(version: str) -> None:
        sender = {"login": LOGIN, "account": "customer", "version": version}
        active.write_text(
            json.dumps(
                {
                    LOGIN: sender,
                    ALIAS: sender,
                    OTHER: {"login": OTHER, "account": "other", "version": "unchanged"},
                    submission.PROBE_LOGIN: {
                        "login": submission.PROBE_LOGIN,
                        "account": submission.PROBE_LOGIN,
                        "version": "probe",
                    },
                }
            )
        )

    monkeypatch.setattr(submission, "ACTIVE", active)
    monkeypatch.setattr(mail_list_pipe, "delivery_session", session)
    monkeypatch.setattr(
        submission, "admission_routes", lambda _: ("mail.example.test", Routes({}, {}))
    )
    publish("initial")
    yield publish
    engine.dispose()


def smtp_message(
    milter: submission.Submission,
    author_headers: list[bytes],
    *,
    login: str = LOGIN,
    envelope: str = ALIAS,
    raw_envelope: str | None = None,
    generation: str = GENERATION,
    cipher: str = "TLS_AES_256_GCM_SHA384",
    ip: str = "127.255.0.1",
    recipients: int = 1,
    recipient: str = submission.PROBE_RECIPIENT,
    queue_id: str = "ABCD12345",
) -> bytes | tuple[bytes, ...] | None:
    if milter.versions is None:
        milter.event(b"C", b"")
    macros = (
        f"M{{auth_authen}}\0{login}\0{{daemon_name}}\0{generation}\0"
        f"{{cipher}}\0{cipher}\0{{client_addr}}\0{ip}\0{{mail_addr}}\0{envelope}\0"
    )
    milter.event(b"D", macros.encode())
    milter.event(
        b"M", f"<{envelope if raw_envelope is None else raw_envelope}>\0".encode()
    )
    for _ in range(recipients):
        milter.event(b"R", f"<{recipient}>\0".encode())
    for header in author_headers:
        name, value = header.split(b":", 1)
        milter.event(b"L", name + b"\0" + value + b"\0")
    milter.event(b"D", f"Ei\0{queue_id}\0".encode())
    return milter.event(b"E", b"")


@pytest.mark.parametrize(
    "headers",
    [
        [b"From: owner@tenant.test"],
        [b"From: box@example.test", b"fRoM: owner@tenant.test"],
        [b"From: box@example.test, owner@tenant.test"],
        [b"From: Group: box@example.test;"],
        [b"From: box@example.test", b"Sender: owner@tenant.test"],
        [b"From: box@example.test", b"Resent-From: owner@tenant.test"],
        [b"From: box@example.test", b"Resent-Sender: owner@tenant.test"],
        [b'From: "owner@tenant.test" <box@example.test>'],
        [b"From: Box <box@example.test>\r\nFrom: owner@tenant.test"],
        [],
    ],
)
def test_filter_rejects_forged_or_ambiguous_author_headers(
    policy: Callable[[str], None], headers: list[bytes]
) -> None:
    assert smtp_message(submission.Submission(), headers) == submission.DENIED


def test_valid_sender_is_reserved_then_charged_only_after_queue_acceptance(
    policy: Callable[[str], None],
) -> None:
    milter = submission.Submission()
    headers = [
        b"FrOm: Mailbox Name\r\n  <ALIAS@other.test>",
        b"Sender: box@example.test",
    ]
    assert smtp_message(
        milter,
        headers,
        login=LOGIN.upper(),
        raw_envelope='"alias"@other.test',
        recipients=99,
    ) == (b"qLpanel submission admission\0", submission.CONTINUE)
    with mail_list_pipe.delivery_session() as db:
        assert db.scalars(select(MailSubmissionUsage)).all() == []
        reservation = db.get(MailSubmissionReservation, "ABCD12345")
        assert reservation is not None and reservation.recipients == 99
    assert (
        smtp_message(milter, headers, recipients=2, queue_id="ABCD12346")
        == submission.RATE_LIMITED
    )
    with mail_list_pipe.delivery_session() as db:
        assert settle(db, "ABCD12345", True, 0)
        assert settle(db, "ABCD12345", True, 0)
        assert sorted(
            row.recipients for row in db.scalars(select(MailSubmissionUsage))
        ) == [99, 99]


def test_mailbox_version_change_only_invalidates_its_existing_smtp_sessions(
    policy: Callable[[str], None],
) -> None:
    milter = submission.Submission()
    milter.event(b"C", b"")
    policy("reset")
    assert smtp_message(milter, [b"From: box@example.test"]) == submission.TEMPFAIL
    assert smtp_message(
        milter, [b"From: owner@tenant.test"], login=OTHER, envelope=OTHER
    ) == (b"qLpanel submission admission\0", submission.CONTINUE)
    assert smtp_message(
        submission.Submission(), [b"From: box@example.test"], queue_id="ABCD12346"
    ) == (b"qLpanel submission admission\0", submission.CONTINUE)


def test_envelope_requires_the_authenticated_mailbox(
    policy: Callable[[str], None],
) -> None:
    milter = submission.Submission()
    headers = [b"From: box@example.test"]
    for envelope in ("", OTHER, "box+tag@example.test"):
        assert (
            smtp_message(milter, headers, envelope=envelope, raw_envelope=LOGIN)
            == submission.DENIED
        )
    assert smtp_message(milter, headers, login="") == submission.DENIED
    assert smtp_message(milter, headers, cipher="") == submission.TEMPFAIL
    assert smtp_message(milter, headers, recipients=0) == submission.TEMPFAIL


def test_probe_exercises_quota_without_leaving_reservations(
    policy: Callable[[str], None],
) -> None:
    milter = submission.Submission()
    login = submission.PROBE_LOGIN
    headers = [f"From: {login}".encode()]
    assert (
        smtp_message(milter, headers, login=login, envelope=login, ip="192.0.2.1")
        == submission.DENIED
    )
    assert smtp_message(milter, headers, login=login, envelope=login) == (
        f"y554 5.7.1 Lpanel submission probe {GENERATION}\0".encode()
    )
    with mail_list_pipe.delivery_session() as db:
        assert db.scalars(select(MailSubmissionUsage)).all() == []
        assert db.scalars(select(MailSubmissionReservation)).all() == []
    assert (
        smtp_message(
            milter,
            headers,
            login=login,
            envelope=login,
            recipients=2,
        )
        == submission.DENIED
    )


def test_list_full_and_rejected_sender_leave_no_reservation(
    policy: Callable[[str], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    list_address = "list@tenant.test"
    private_address = "list-1@lpanel-list.invalid"
    monkeypatch.setattr(
        submission,
        "admission_routes",
        lambda _: ("mail.example.test", Routes({list_address: private_address}, {})),
    )
    reservations: list[set[str]] = []

    def reserve(
        db: Session, recipients: set[str], queue_id: str, message: bytes
    ) -> None:
        reservations.append(set(recipients))
        raise mail_lists.IntakeFull

    monkeypatch.setattr(mail_lists, "reserve_in_transaction", reserve)
    milter = submission.Submission()
    assert (
        smtp_message(milter, [b"From: owner@tenant.test"], recipient=list_address)
        == submission.DENIED
    )
    assert reservations == []
    assert (
        smtp_message(milter, [b"From: box@example.test"], recipient=list_address)
        == FULL
    )
    assert reservations == [{private_address}]
    with mail_list_pipe.delivery_session() as db:
        assert db.scalars(select(MailSubmissionReservation)).all() == []
        assert db.scalars(select(MailSubmissionUsage)).all() == []


def test_postfix_later_reject_releases_both_reservations(
    policy: Callable[[str], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    list_address = "list@tenant.test"
    monkeypatch.setattr(
        submission,
        "admission_routes",
        lambda _: (
            "mail.example.test",
            Routes({list_address: "list-1@lpanel-list.invalid"}, {}),
        ),
    )

    def reserve(
        db: Session, recipients: set[str], queue_id: str, message: bytes
    ) -> None:
        db.add(
            MailListPost(
                generation=1,
                list_id="list",
                queue_id=queue_id,
                received_at=0,
                subject="Test",
                state="reserved",
                message=message,
            )
        )

    monkeypatch.setattr(mail_lists, "reserve_in_transaction", reserve)
    # Supply a real published ownership row for the foreign key.
    with mail_list_pipe.delivery_session() as db, db.begin():
        db.add(
            User(
                id=1,
                email="owner@example.test",
                password_hash="fixture",
                role="client",
                name="Owner",
            )
        )
        db.add(
            Plan(
                id=1,
                slug="test",
                name="Test",
                description="",
                price_cents=0,
                currency="USD",
                period="monthly",
                disk_mb=100,
                bandwidth_gb=1,
                max_sites=1,
                max_databases=1,
            )
        )
        db.flush()
        db.add(Account(id=1, owner_user_id=1, plan_id=1, username="owner"))
        db.flush()
        db.add(Site(id=1, account_id=1, domain="tenant.test", php_version="8.3"))
        db.flush()
        db.add(MailTrackingOwnership(generation=1, site_id=1))
    assert smtp_message(
        submission.Submission(), [b"From: box@example.test"], recipient=list_address
    ) == (b"qLpanel submission admission\0", submission.CONTINUE)
    with mail_list_pipe.delivery_session() as db:
        assert db.scalar(select(MailListPost)) is not None
    with mail_list_pipe.delivery_session() as db:
        assert not settle(db, "ABCD12345", False, 2**63 - 1)
        assert db.scalar(select(MailListPost)) is None
        assert db.scalar(select(MailSubmissionReservation)) is None
        assert db.scalar(select(MailSubmissionUsage)) is None


def test_queue_worker_releases_only_accepted_mail_and_waits_for_open_cleanup(
    tmp_path: Path,
    fake_agent: FakeAgent,
) -> None:
    engine = create_db_engine(f"sqlite:///{tmp_path / 'queue.db'}", mode="rwc")
    Base.metadata.create_all(engine)
    accepted, rejected, in_progress = ("QID00001", "QID00002", "QID00003")
    with Session(engine) as db, db.begin():
        for queue_id in (accepted, rejected, in_progress):
            db.add(
                MailSubmissionReservation(
                    queue_id=queue_id,
                    login=LOGIN,
                    account="customer",
                    second=int(time()) - 300,
                    recipients=1,
                    confirmed=False,
                )
            )
    fake_agent.queue_result(
        {
            "messages": [
                {
                    "id": accepted,
                    "queue": "hold",
                    "arrival_time": 1,
                    "size_bytes": 64,
                    "sender": LOGIN,
                    "recipients": [],
                    "recipient_count": 1,
                    "token": "a" * 64,
                }
            ],
            "truncated": False,
            "next_cursor": None,
        }
    )
    # Reconciliation orders IDs so selection and settlement are deterministic.
    fake_agent.queue_result({})
    fake_agent.queue_result({"missing": True})
    fake_agent.queue_result({"missing": False})

    async def run() -> None:
        async with fake_agent.serve():
            await reconcile(engine, AgentClient(fake_agent.socket_path))

    asyncio.run(run())
    assert [call["params"]["action"] for call in fake_agent.calls] == [
        "list",
        "change",
        "submission_pending",
        "submission_pending",
    ]
    assert fake_agent.calls[1]["params"]["id"] == accepted
    with Session(engine) as db:
        assert db.get(MailSubmissionReservation, accepted) is None
        assert db.get(MailSubmissionReservation, rejected) is None
        assert db.get(MailSubmissionReservation, in_progress) is not None
        assert sorted(
            row.recipients for row in db.scalars(select(MailSubmissionUsage))
        ) == [1, 1]
    engine.dispose()


def test_milter_drops_auth_and_author_state_on_aborted_message(
    policy: Callable[[str], None],
) -> None:
    payloads = [
        b"O" + OPTIONS.pack(6, 0x20, 0xFFFF),
        f"DM{{auth_authen}}\0{LOGIN}\0".encode(),
        f"M<{LOGIN}>\0".encode(),
        f"LFrom\0{LOGIN}\0".encode(),
        b"A",
        f"M<{LOGIN}>\0".encode(),
        b"R<recipient@example.org>\0",
        b"E",
        b"Q",
    ]
    client = BytesIO(b"".join(LENGTH.pack(len(item)) + item for item in payloads))
    response = BytesIO()
    serve(client, response, submission.Submission())
    assert response.getvalue().endswith(
        LENGTH.pack(len(submission.TEMPFAIL)) + submission.TEMPFAIL
    )


@pytest.mark.parametrize(
    ("stale_port", "failure"),
    [
        (None, None),
        (587, "generation"),
        (465, "generation"),
        (587, "scanner"),
        (465, "scanner"),
        (587, "banner"),
        (465, "banner"),
    ],
)
def test_live_probe_requires_authenticated_candidate_decision_on_both_ports(
    stale_port: int | None, failure: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = (
        Path(__file__).resolve().parents[2]
        / "agent/crates/agent/src/mail/submission_probe.py"
    )
    verify = runpy.run_path(str(path))["verify"]
    checked = []
    login = submission.PROBE_LOGIN
    banner = "mail.example.test ESMTP Postfix (Lpanel new)"
    scanner_recipient = "probe@lpanel-smtp-probe.invalid"

    class Client:
        def __init__(self, **options: object) -> None:
            self.tls = "context" in options
            self.esmtp_features: dict[str, str] = {}
            self.authenticated = False
            self.recipient = ""

        def connect(self, host: str, port: int) -> tuple[int, bytes]:
            assert host == "mail.example.test"
            self.port = port
            assert self.tls == (port == 465)
            if port == stale_port and failure == "banner":
                return 220, b"stale policy"
            return 220, banner.encode()

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def ehlo(self) -> None:
            self.esmtp_features = {"auth": "PLAIN LOGIN"} if self.tls else {}

        def has_extn(self, name: str) -> bool:
            return name in self.esmtp_features

        def starttls(self, **options: object) -> None:
            assert "context" in options and not self.tls
            self.tls = True

        def mail(self, sender: str) -> tuple[int, bytes]:
            assert sender == login
            return (250 if self.tls else 530), b""

        def rcpt(self, recipient: str) -> tuple[int, bytes]:
            assert recipient in {submission.PROBE_RECIPIENT, scanner_recipient}
            self.recipient = recipient
            return (250 if self.authenticated else 554), b""

        def rset(self) -> tuple[int, bytes]:
            return 250, b""

        def login(self, name: str, password: str) -> tuple[int, bytes]:
            assert name == login and password == "temporary-secret" and self.tls
            self.authenticated = True
            return 235, b""

        def data(self, message: str) -> tuple[int, bytes]:
            assert self.authenticated and message.startswith(f"From: {login}\r\n")
            if self.recipient == scanner_recipient:
                if self.port == stale_port and failure == "scanner":
                    return 451, b"4.7.1 stale scanner"
                marker = next(
                    line
                    for line in message.splitlines()
                    if line.startswith("X-Lpanel-Policy-Probe: ")
                )
                _, nonce = marker.removeprefix("X-Lpanel-Policy-Probe: ").split(":")
                return (
                    451,
                    f"4.7.1 Lpanel SMTP probe new unrated {nonce} scanned".encode(),
                )
            checked.append(self.port)
            generation = (
                "stale"
                if self.port == stale_port and failure == "generation"
                else GENERATION
            )
            return 554, f"5.7.1 Lpanel submission probe {generation}".encode()

    monkeypatch.setitem(verify.__globals__, "verify_bindings", lambda: None)
    monkeypatch.setitem(verify.__globals__, "LoopbackSMTP", Client)
    monkeypatch.setitem(verify.__globals__, "LoopbackSMTPS", Client)
    args = (
        "mail.example.test",
        GENERATION,
        login,
        "temporary-secret",
        banner,
        (scanner_recipient, "new", "unrated", "scanner-key"),
    )
    if failure is None:
        verify(*args)
    else:
        with pytest.raises(
            ValueError,
            match={
                "generation": "candidate policy at end of data",
                "scanner": "live scanner policy",
                "banner": "SMTP policy greeting",
            }[failure],
        ):
            verify(*args)
    expected = [587, 465] if stale_port != 587 else [587]
    if failure == "banner":
        expected.remove(stale_port)
    assert checked == expected


@pytest.mark.parametrize("port", [465, 587])
def test_closed_probe_rejects_a_lingering_ipv6_listener(
    port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = (
        Path(__file__).resolve().parents[2]
        / "agent/crates/agent/src/mail/submission_probe.py"
    )
    verify_closed = runpy.run_path(str(path))["verify_closed"]

    def listeners(table: str) -> Iterator[str]:
        if table.endswith("tcp6"):
            yield f"{'0' * 32}:{port:04X}"

    monkeypatch.setitem(verify_closed.__globals__, "listeners", listeners)
    with pytest.raises(ValueError, match="still listening"):
        verify_closed()


def test_probe_connections_bind_only_from_the_verification_range(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = (
        Path(__file__).resolve().parents[2]
        / "agent/crates/agent/src/mail/submission_probe.py"
    )
    connect = runpy.run_path(str(path))["connect"]
    socket = connect.__globals__["socket"]
    secrets = connect.__globals__["secrets"]
    octets = iter([1, 2, 3, 4])
    calls = []
    monkeypatch.setattr(secrets, "randbelow", lambda _: next(octets))
    monkeypatch.setattr(socket, "create_connection", lambda *args: calls.append(args))
    connect(587, 2)
    connect(465, 2)
    assert calls == [
        (("127.0.0.1", 587), 2, ("127.255.1.2", 0)),
        (("127.0.0.1", 465), 2, ("127.255.3.4", 0)),
    ]


def test_rolling_limits_are_atomic_and_shared_across_an_accounts_mailboxes(
    tmp_path: Path,
) -> None:
    from lpanel.db import write_transaction

    engine = create_db_engine(f"sqlite:///{tmp_path / 'rates.db'}", mode="rwc")
    Base.metadata.create_all(engine)
    now = 7200
    with Session(engine) as db, write_transaction(db):
        for index in range(4):
            submission.record_usage(
                db, f"box{index}@example.test", "customer", 100, now
            )
    racers = Barrier(2)

    def attempt(index: int) -> bool:
        login = f"racer{index}@other.test"
        sender: submission.Sender = {
            "login": login,
            "account": "customer",
            "version": "1",
        }
        racers.wait(timeout=5)
        with Session(engine) as db, write_transaction(db):
            if not submission.quota_available(db, sender, 100, now + 1):
                return False
            submission.record_usage(db, login, "customer", 100, now + 1)
            return True

    with ThreadPoolExecutor(2) as workers:
        assert sorted(workers.map(attempt, range(2))) == [False, True]
    with Session(engine) as db:
        sender: submission.Sender = {
            "login": "box0@example.test",
            "account": "customer",
            "version": "1",
        }
        assert not submission.quota_available(db, sender, 1, now + 3599)
        assert submission.quota_available(db, sender, 100, now + 3600)
    engine.dispose()
