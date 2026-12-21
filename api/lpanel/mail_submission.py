"""Postfix submission filter for authenticated author addresses and send limits."""

from __future__ import annotations

import json
import os
import re
import sys
from email.headerregistry import AddressHeader, BaseHeader
from email.policy import default
from pathlib import Path
from time import time
from typing import TYPE_CHECKING, TypedDict

from lpanel.mail_admission import (
    CONTINUE,
    GENERATION,
    NO_CONNECT,
    OPTIONS,
    PROTOCOL_OPTIONS,
    SKIP_BODY,
    Admission,
    Routes,
    address,
    serve,
)

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

ACTIVE = Path("/etc/postfix/lpanel-submission-active")
MAILBOX_LIMIT = 100
ACCOUNT_LIMIT = 500
WINDOW = 3600
TEMPFAIL = b"y451 4.3.0 SMTP submission policy temporarily unavailable\0"
RATE_LIMITED = b"y451 4.7.0 Hourly sending limit reached. Try again later.\0"
DENIED = b"y553 5.7.1 Sender address is not authorized for this mailbox\0"
PROBE_LOGIN = "lpanel-submission-probe@lpanel-list.invalid"
PROBE_RECIPIENT = "postmaster@[127.0.0.1]"
AUTHOR_HEADERS = {b"from", b"sender", b"resent-from", b"resent-sender"}
MAX_CONFIG = 4 * 1024 * 1024


class Sender(TypedDict):
    login: str
    account: str
    version: str


def quota_available(db: Session, sender: Sender, recipients: int, now: int) -> bool:
    from sqlalchemy import func, select

    from lpanel.models import MailSubmissionReservation, MailSubmissionUsage

    for scope, identity, pending_identity, limit in (
        ("mailbox", sender["login"], MailSubmissionReservation.login, MAILBOX_LIMIT),
        (
            "account",
            sender["account"],
            MailSubmissionReservation.account,
            ACCOUNT_LIMIT,
        ),
    ):
        used = (
            db.scalar(
                select(func.sum(MailSubmissionUsage.recipients)).where(
                    MailSubmissionUsage.scope == scope,
                    MailSubmissionUsage.identity == identity,
                    MailSubmissionUsage.second > now - WINDOW,
                )
            )
            or 0
        )
        pending = (
            db.scalar(
                select(func.sum(MailSubmissionReservation.recipients)).where(
                    pending_identity == identity,
                    MailSubmissionReservation.confirmed.is_(False),
                )
            )
            or 0
        )
        if used + pending + recipients > limit:
            return False
    return True


def record_usage(
    db: Session, login: str, account: str, recipients: int, now: int
) -> None:
    from sqlalchemy import delete
    from sqlalchemy.dialects.sqlite import insert

    from lpanel.models import MailSubmissionUsage

    db.execute(
        delete(MailSubmissionUsage).where(MailSubmissionUsage.second <= now - WINDOW)
    )
    for scope, identity in (("mailbox", login), ("account", account)):
        row = insert(MailSubmissionUsage).values(
            scope=scope, identity=identity, second=now, recipients=recipients
        )
        db.execute(
            row.on_conflict_do_update(
                index_elements=["scope", "identity", "second"],
                set_={
                    "recipients": MailSubmissionUsage.recipients
                    + row.excluded.recipients
                },
            )
        )


def identities() -> dict[str, Sender]:
    with ACTIVE.open("rb") as source:
        raw = source.read(MAX_CONFIG + 1)
    if len(raw) > MAX_CONFIG:
        raise ValueError("SMTP identity configuration exceeds the size limit")
    senders: dict[str, Sender] = json.loads(raw)
    return senders


def admission_routes(context: bytes) -> tuple[str, Routes]:
    # Postfix passes its own immutable route revision to the Milter. Existing
    # SMTP sessions must resolve recipients with the same maps as cleanup.
    listener, dot, route_generation = context.decode("ascii").partition(".")
    if GENERATION.fullmatch(listener) is None:
        raise ValueError("Invalid SMTP submission listener revision")
    if not dot:
        return "", Routes({}, {})
    if GENERATION.fullmatch(route_generation) is None:
        raise ValueError("Invalid SMTP submission route revision")
    return Routes.load(route_generation)


def author_address(name: bytes, value: bytes) -> str:
    if len(value) > 8192:
        raise ValueError("Author header exceeds its size limit")
    unfolded = re.sub(rb"\r?\n[ \t]+", b" ", value)
    if any(byte in unfolded for byte in (b"\r", b"\n", b"\0")):
        raise ValueError("Invalid author header folding")
    # Parse every identity header as a From field to use the address-list
    # grammar, then require exactly one unambiguous mailbox.
    header = default.header_factory("From", unfolded.decode("utf-8"))
    if (
        not isinstance(header, AddressHeader)
        or not isinstance(header, BaseHeader)
        or header.defects
        or len(header.addresses) != 1
        or any(group.display_name is not None for group in header.groups)
    ):
        raise ValueError(f"Invalid {name!r} address")
    author = header.addresses[0]
    addr_spec = author.addr_spec.lower()
    if "@" in author.display_name and author.display_name.lower() != addr_spec:
        raise ValueError("Author display name contains a different mailbox address")
    return addr_spec


class Submission:
    def __init__(self) -> None:
        self.versions: dict[str, Sender] | None = None
        self.admission = Admission(Routes({}, {}), "")
        self.reset()

    def reset(self) -> None:
        self.admission.reset()
        self.macros: dict[bytes, bytes] = {}
        self.sender = ""
        self.recipients = 0
        self.probe_recipient = False
        self.authors: dict[bytes, str] = {}
        self.invalid_author = False

    def finish(self, part: bytes) -> bytes | tuple[bytes, ...]:
        from sqlalchemy.exc import SQLAlchemyError

        from lpanel.db import write_transaction
        from lpanel.mail_list_pipe import delivery_session
        from lpanel.models import MailSubmissionReservation
        from lpanel.services import mail_lists

        try:
            login = self.macros.get(b"{auth_authen}", b"").decode("ascii").lower()
            context = (
                self.macros.get(b"{daemon_name}", b"").decode("ascii").partition(".")[0]
            )
            probe = login == PROBE_LOGIN
            if not self.macros.get(b"{cipher}") or self.recipients < 1:
                return TEMPFAIL
            if probe and (
                not self.macros.get(b"{client_addr}", b"").startswith(b"127.255.")
                or self.recipients != 1
                or not self.probe_recipient
            ):
                return DENIED
            senders = identities()
            sender = senders.get(self.sender)
            authors = [senders.get(author) for author in self.authors.values()]
            if (
                not login
                or sender is None
                or sender["login"] != login
                or self.invalid_author
                or b"from" not in self.authors
                or any(author is None or author["login"] != login for author in authors)
            ):
                return DENIED
            # The connection snapshot predates authentication. An old SASL
            # session can never submit under the new credential or alias version.
            previous = self.versions.get(login) if self.versions is not None else None
            if not probe and (
                previous is None or previous["version"] != sender["version"]
            ):
                return TEMPFAIL
            intake = self.admission
            if intake.recipient_error is not None:
                return intake.recipient_error
            if intake.recipients and (result := intake.append(part)) != CONTINUE:
                return result
            queue_id = intake.queue_id
            if not probe and not mail_lists.QUEUE_ID.fullmatch(queue_id):
                return TEMPFAIL
            now = int(time())
            with (
                delivery_session(allow_disabled=probe) as db,
                write_transaction(db, busy_timeout_ms=1000),
            ):
                if not quota_available(db, sender, self.recipients, now):
                    return RATE_LIMITED
                if probe:
                    # The real policy path is exercised without queueing or
                    # creating a quota or a list reservation.
                    return f"y554 5.7.1 Lpanel submission probe {context}\0".encode(
                        "ascii"
                    )
                if intake.recipients:
                    mail_lists.reserve_in_transaction(
                        db, intake.recipients, queue_id, bytes(intake.message)
                    )
                db.add(
                    MailSubmissionReservation(
                        queue_id=queue_id,
                        login=login,
                        account=sender["account"],
                        second=now,
                        recipients=self.recipients,
                        confirmed=False,
                    )
                )
            # Queue acceptance is evidenced by this ID appearing in hold.
            # Only the worker can settle and release the queue entry.
            return b"qLpanel submission admission\0", CONTINUE
        except mail_lists.IntakeFull:
            from lpanel.mail_admission import FULL

            return FULL
        except mail_lists.IntakeRateLimited:
            from lpanel.mail_admission import RATE_LIMITED as INTAKE_RATE_LIMITED

            return INTAKE_RATE_LIMITED
        except mail_lists.BadPost:
            from lpanel.mail_admission import BAD_POST

            return BAD_POST
        except (
            mail_lists.DeliveryDeferred,
            OSError,
            SQLAlchemyError,
            TypeError,
            ValueError,
            KeyError,
            AttributeError,
        ):
            return TEMPFAIL

    def event(self, command: bytes, data: bytes) -> bytes | tuple[bytes, ...] | None:
        match command:
            case b"O":
                version, actions, flags = OPTIONS.unpack(data)
                if version < 6 or not actions & 0x20:
                    raise ValueError("Postfix does not support Milter quarantine")
                flags &= PROTOCOL_OPTIONS & ~NO_CONNECT
                self.admission.skip_body = bool(flags & SKIP_BODY)
                return b"O" + OPTIONS.pack(6, 0x20, flags)
            case b"C":
                self.versions = identities()
            case b"A":
                self.reset()
                return None
            case b"K":
                self.versions = None
                self.reset()
                return None
            case b"D" if data[:1] == b"M":
                self.reset()
                fields = data[1:-1].split(b"\0") if len(data) > 1 else []
                self.macros = dict(zip(fields[::2], fields[1::2], strict=True))
                return None
            case b"M":
                self.sender = address(self.macros.get(b"{mail_addr}", b"")).lower()
                self.admission.mail_host, self.admission.routes = admission_routes(
                    self.macros.get(b"{daemon_name}", b"")
                )
            case b"L":
                name, value, _ = data.split(b"\0", 2)
                name = name.strip().lower()
                if name in AUTHOR_HEADERS:
                    try:
                        if name in self.authors:
                            raise ValueError("Duplicate author header")
                        self.authors[name] = author_address(name, value)
                    except ValueError:
                        self.invalid_author = True
            case b"E":
                decision = self.finish(data)
                self.reset()
                return decision
        result = self.admission.event(command, data)
        if (
            command == b"R"
            and result == CONTINUE
            and self.admission.recipient_error is None
        ):
            self.recipients += 1
            self.probe_recipient = (
                address(data.split(b"\0", 1)[0]).lower() == PROBE_RECIPIENT
            )
        return result


def main() -> int:
    if os.geteuid() == 0:
        return os.EX_USAGE
    try:
        serve(sys.stdin.buffer, sys.stdout.buffer, Submission())
    except (OSError, ValueError):
        return os.EX_TEMPFAIL
    return os.EX_OK


if __name__ == "__main__":
    raise SystemExit(main())
