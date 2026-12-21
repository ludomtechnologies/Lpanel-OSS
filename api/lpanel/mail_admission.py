"""Postfix before-queue Milter for managed lists and split delivery."""

from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
import sys
from contextlib import closing
from pathlib import Path
from struct import Struct
from typing import BinaryIO, Protocol

LIST_DOMAIN = "lpanel-list.invalid"
MAX_MESSAGE = 256 * 1024
LENGTH = Struct("!I")
OPTIONS = Struct("!III")
# Milter protocol v6 option bits. The filter needs MAIL, RCPT, headers,
# end-of-headers, body, and end-of-message callbacks.
NO_CONNECT = 1 << 0
NO_HELO = 1 << 1
NO_UNKNOWN = 1 << 8
NO_DATA = 1 << 9
SKIP_BODY = 1 << 10
PROTOCOL_OPTIONS = NO_CONNECT | NO_HELO | NO_UNKNOWN | NO_DATA | SKIP_BODY
MAX_FRAME = 1024 * 1024
CONTINUE = b"c"
TEMPFAIL = (
    b"y451 4.3.0 Mail recipient verification or list intake temporarily unavailable\0"
)
FULL = b"y452 4.2.2 Mailing list moderation queue is full; try again later\0"
RATE_LIMITED = b"y451 4.7.0 Mailing list intake rate exceeded; try again later\0"
TOO_LARGE = b"y552 5.3.4 Mailing list messages may not exceed 256 KiB\0"
BAD_POST = b"y554 5.6.0 Invalid mailing list message\0"
NO_RECIPIENT = b"y550 5.1.1 Recipient rejected by the secondary mail server\0"
PRIVATE_RECIPIENT = b"y550 5.1.1 Private mailing list delivery address\0"
PROBE_LOCAL = "lpanel-split-probe"
GENERATION = re.compile(r"[0-9a-f]{64}")


def address(field: bytes) -> str:
    value = field.decode("utf-8")
    if value.startswith("<") and value.endswith(">"):
        value = value[1:-1]
    return value


class Routes:
    def __init__(self, aliases: dict[str, str], split: dict[str, str]) -> None:
        self.aliases = aliases
        self.split = split

    @classmethod
    def load(cls, generation: str) -> tuple[str, Routes]:
        host, aliases, split = json.loads(
            Path(f"/etc/postfix/lpanel-admission.{generation}").read_bytes()
        )
        return host, cls(
            dict(line.split(" ", 1) for line in aliases.splitlines()), split
        )

    def resolve(self, recipient: str) -> tuple[str, str | None]:
        """Follow managed virtual aliases in the same order as Postfix."""
        for _ in range(1000):
            local, at, domain = recipient.rpartition("@")
            if not at:
                return recipient, None
            domain = domain.lower().removesuffix(".")
            if local.startswith('"') and local.endswith('"'):
                local = re.sub(r"\\(.)", r"\1", local[1:-1])
            base, plus, extension = local.partition("+")
            target = self.aliases.get(f"{local.lower()}@{domain}")
            if target is None:
                target = self.aliases.get(f"{base.lower()}@{domain}")
                if target is not None and plus:
                    name, _, host = target.rpartition("@")
                    target = f"{name}+{extension}@{host}"
            if target is None:
                target = self.aliases.get(f"@{domain}")
            if target is None:
                return recipient, self.split.get(domain)
            if target.lower() == recipient.lower():
                # Mailbox identity entries override a catch-all or split route.
                return target, None
            recipient = target
        raise ValueError("Virtual alias expansion exceeded the maximum depth")


def published_split(domain: str, relay: str) -> bool:
    # Match the API's apply receipt before using a newly loaded relay.
    from sqlalchemy import select
    from sqlalchemy.exc import SQLAlchemyError

    from lpanel.mail_list_pipe import delivery_session
    from lpanel.models import MailDomainAuthorization, MailSettings, Site
    from lpanel.services.mail_lists import DeliveryDeferred

    try:
        with delivery_session() as db:
            config = db.scalar(
                select(MailSettings.applied_config)
                .join(Site, Site.id == MailSettings.site_id)
                .join(
                    MailDomainAuthorization, MailDomainAuthorization.site_id == Site.id
                )
                .where(Site.domain == domain)
            )
    except (DeliveryDeferred, OSError, SQLAlchemyError, ValueError):
        return False
    return config is not None and config.get("split_delivery") == relay


def verify_split(relay: str, recipient: str, sender: str, mail_host: str) -> bytes:
    # Prevent recursive probes even when a relay hostname points back to Lpanel.
    if sender.rpartition("@")[0].lower() == PROBE_LOCAL:
        return TEMPFAIL
    if any(ord(char) < 32 or ord(char) == 127 for char in recipient):
        return TEMPFAIL
    try:
        with closing(
            smtplib.SMTP(relay, 25, local_hostname=mail_host, timeout=3)
        ) as smtp:
            smtp.ehlo_or_helo_if_needed()
            if smtp.has_extn("starttls"):
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo_or_helo_if_needed()
            options = [] if recipient.isascii() else ["SMTPUTF8"]
            code, _ = smtp.mail(f"{PROBE_LOCAL}@{mail_host}", options)
            if code != 250:
                return TEMPFAIL
            code, _ = smtp.docmd("RCPT", f"TO:<{recipient}>")
    except (OSError, ValueError):
        return TEMPFAIL
    if code in {250, 251}:
        return CONTINUE
    return NO_RECIPIENT if 500 <= code < 600 else TEMPFAIL


class Admission:
    def __init__(self, routes: Routes, mail_host: str) -> None:
        self.routes = routes
        self.mail_host = mail_host
        self.skip_body = False
        self.reset()

    def reset(self) -> None:
        self.sender = ""
        self.recipients: set[str] = set()
        self.queue_id = ""
        self.resolved_recipient = ""
        self.smtp_recipient = False
        self.recipient_error: bytes | None = None
        self.message = bytearray()
        self.oversized = False

    def append(self, part: bytes) -> bytes:
        if self.oversized or len(self.message) + len(part) > MAX_MESSAGE:
            self.oversized = True
            return TOO_LARGE
        self.message.extend(part)
        return CONTINUE

    def rcpt(self, recipient: str) -> bytes:
        if recipient.rpartition("@")[2].lower().removesuffix(".") == LIST_DOMAIN:
            return PRIVATE_RECIPIENT
        try:
            target, relay = self.routes.resolve(recipient)
        except ValueError:
            return TEMPFAIL
        if relay is not None:
            domain = target.rpartition("@")[2].lower().removesuffix(".")
            if not published_split(domain, relay):
                return TEMPFAIL
            return verify_split(relay, target, self.sender, self.mail_host)
        if target.rpartition("@")[2].lower() == LIST_DOMAIN:
            if not self.sender:
                return BAD_POST
            self.recipients.add(target.lower())
        return CONTINUE

    def finish(self, part: bytes) -> bytes:
        if self.recipient_error is not None:
            return self.recipient_error
        if not self.recipients:
            return CONTINUE
        result = self.append(part)
        if result != CONTINUE:
            return result
        # Ordinary SMTP connections do not need the panel or database imports.
        from sqlalchemy.exc import SQLAlchemyError

        from lpanel.mail_list_pipe import delivery_session
        from lpanel.services import mail_lists

        if not mail_lists.QUEUE_ID.fullmatch(self.queue_id):
            return TEMPFAIL
        try:
            with delivery_session() as db:
                mail_lists.reserve(
                    db, self.recipients, self.queue_id, bytes(self.message)
                )
        except mail_lists.IntakeFull:
            return FULL
        except mail_lists.IntakeRateLimited:
            return RATE_LIMITED
        except mail_lists.BadPost:
            return BAD_POST
        except (mail_lists.DeliveryDeferred, SQLAlchemyError, OSError, ValueError):
            return TEMPFAIL
        return CONTINUE

    def event(self, command: bytes, data: bytes) -> bytes | None:
        match command:
            case b"O":
                version, _, flags = OPTIONS.unpack(data)
                if version < 6:
                    raise ValueError("Unsupported Milter version")
                self.skip_body = bool(flags & SKIP_BODY)
                return b"O" + OPTIONS.pack(6, 0, flags & PROTOCOL_OPTIONS)
            case b"A" | b"K":
                self.reset()
                return None
            case b"D":
                if data[:1] in {b"E", b"R"} and len(data) > 1:
                    fields = data[1:-1].split(b"\0")
                    macros = dict(zip(fields[::2], fields[1::2], strict=True))
                    if data[:1] == b"E":
                        self.queue_id = macros.get(b"i", b"").decode("ascii")
                    else:
                        self.resolved_recipient = address(
                            macros.get(b"{rcpt_addr}", b"")
                        )
                        # Postfix supplies this macro only to smtpd_milters.
                        self.smtp_recipient = bool(macros.get(b"{rcpt_mailer}"))
                return None
            case b"M":
                self.reset()
                self.sender = address(data.split(b"\0", 1)[0])
            case b"R":
                recipient = self.resolved_recipient or address(data.split(b"\0", 1)[0])
                self.resolved_recipient = ""
                smtp_recipient, self.smtp_recipient = self.smtp_recipient, False
                result = self.rcpt(recipient)
                if not smtp_recipient and result != CONTINUE:
                    # cleanup(8) cannot reject simulated RCPT commands.
                    self.recipient_error = self.recipient_error or result
                    return CONTINUE
                return result
            case b"L" if self.recipients:
                name, value, _ = data.split(b"\0", 2)
                return self.append(name + b": " + value + b"\r\n")
            case b"N" if self.recipients:
                return self.append(b"\r\n")
            case b"B":
                if self.recipients:
                    return self.append(data)
                if self.skip_body:
                    return b"s"
            case b"E":
                result = self.finish(data)
                self.reset()
                return result
        return CONTINUE


class Milter(Protocol):
    def event(
        self, command: bytes, data: bytes
    ) -> bytes | tuple[bytes, ...] | None: ...


def serve(client: BinaryIO, response: BinaryIO, admission: Milter) -> None:
    while header := client.read(LENGTH.size):
        (size,) = LENGTH.unpack(header)
        if not 0 < size <= MAX_FRAME:
            raise ValueError("Invalid Milter frame length")
        request = client.read(size)
        if len(request) != size:
            raise ValueError("Incomplete Milter frame")
        if request[:1] == b"Q":
            return
        if (reply := admission.event(request[:1], request[1:])) is not None:
            response.writelines(
                LENGTH.pack(len(packet)) + packet
                for packet in ((reply,) if isinstance(reply, bytes) else reply)
            )
            response.flush()


def main() -> int:
    if len(sys.argv) != 2 or os.geteuid() == 0 or not GENERATION.fullmatch(sys.argv[1]):
        return os.EX_USAGE
    try:
        mail_host, routes = Routes.load(sys.argv[1])
        serve(sys.stdin.buffer, sys.stdout.buffer, Admission(routes, mail_host))
    except (OSError, ValueError):
        return os.EX_TEMPFAIL
    return os.EX_OK


if __name__ == "__main__":
    raise SystemExit(main())
