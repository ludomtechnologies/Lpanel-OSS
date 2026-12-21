"""Hosted mailing lists. SMTP receipt stages posts for a site's owner to review."""

from __future__ import annotations

import asyncio
import binascii
import logging
import re
import smtplib
from base64 import b64decode
from collections.abc import Sequence
from contextlib import closing, suppress
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.parser import BytesHeaderParser
from email.utils import formatdate, make_msgid
from hashlib import sha256
from quopri import decodestring
from secrets import token_hex
from time import time
from typing import Literal

from pydantic import BaseModel, ConfigDict
from sqlalchemy import Engine, delete, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.mail_admission import MAX_MESSAGE
from lpanel.models import (
    MailDomainAuthorization,
    MailListMember,
    MailListPost,
    MailSettings,
    MailTrackingOwnership,
    Site,
)
from lpanel.services import client_budgets, mail, mailer
from lpanel.services.audit import audit
from lpanel.site_names import domain_key

MAX_HEADERS = 16 * 1024
MAX_PENDING_PER_LIST = 10
MAX_PENDING_PER_ACCOUNT = 30
MAX_RETAINED_PER_ACCOUNT = 512
MAX_INTAKE_PER_LIST_PER_MINUTE = 12
MAX_INTAKE_PER_ACCOUNT_PER_MINUTE = 36
MAX_MEMBERS = 100
INVITATION_LIFETIME = 48 * 3600
POST_LIFETIME = 7 * 86400
REJECTED_RETENTION = 3600
PURGE_INTERVAL = 300
QUEUE_ID = re.compile(r"[A-Za-z0-9]{5,64}")
TOKEN = re.compile(r"[a-f0-9]{64}")
PIPE_RECIPIENT = re.compile(r"([1-9][0-9]{0,18})-([a-f0-9]{32})")
logger = logging.getLogger(__name__)


class DeliveryDeferred(Exception):
    pass


class IntakeFull(Exception):
    pass


class IntakeRateLimited(Exception):
    pass


class SubmissionFailed(Exception):
    pass


class BadPost(ValueError):
    pass


@dataclass(frozen=True)
class Submission:
    state: Literal["submitted", "pending", "uncertain", "all_refused"]
    refused: tuple[str, ...] = ()


class ModerationResult(BaseModel):
    refused_members: tuple[str, ...]


class MemberEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: mail.Destination


class ModeratePost(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["approve", "reject"]


class MemberView(BaseModel):
    address: str
    confirmed: bool


class PostView(BaseModel):
    queue_id: str
    subject: str
    received_at: int
    state: str


class ListView(BaseModel):
    members: list[MemberView]
    posts: list[PostView]


def _published(
    db: Session, site_id: int, generation: int, *, local: str = "", list_id: str = ""
) -> mail.MailingList | None:
    record = db.get(MailSettings, site_id)
    if record is None or db.get(MailDomainAuthorization, site_id) is None:
        return None
    return next(
        (
            item
            for item in mail.PublishedMail.from_record(record).lists
            if item.generation == generation
            and (item.local == local or item.id == list_id)
        ),
        None,
    )


def _owned(
    db: Session, site_id: int, local: str, owner_id: int
) -> tuple[Site, int, mail.MailingList]:
    site, account = mail._site(db, site_id, owner_id)
    item = _published(db, site_id, mail.tracking_generation(db, site_id), local=local)
    if item is None or account.deletion_pending or site.pending_action == "delete":
        raise mail.MailSiteNotFound("Published mailing list not found.")
    return site, account.id, item


def view(db: Session, site_id: int, local: str, owner_id: int) -> ListView:
    _, _, item = _owned(db, site_id, local, owner_id)
    members = db.scalars(
        select(MailListMember)
        .where(
            MailListMember.generation == item.generation,
            MailListMember.list_id == item.id,
            or_(
                MailListMember.expires_at.is_(None),
                MailListMember.expires_at > int(time()),
            ),
        )
        .order_by(MailListMember.address)
    )
    posts = db.execute(
        select(
            MailListPost.queue_id,
            MailListPost.subject,
            MailListPost.received_at,
            MailListPost.state,
        )
        .where(
            MailListPost.generation == item.generation,
            MailListPost.list_id == item.id,
            MailListPost.received_at >= int(time()) - POST_LIFETIME,
            MailListPost.state.in_(("pending", "uncertain")),
        )
        .order_by(MailListPost.state, MailListPost.received_at, MailListPost.queue_id)
        .limit(30)
    )
    return ListView(
        members=[
            MemberView(address=row.address, confirmed=row.token_digest is None)
            for row in members
        ],
        posts=[
            PostView(queue_id=key, subject=subject, received_at=received, state=state)
            for key, subject, received, state in posts
        ],
    )


def invite(
    db: Session,
    settings: Settings,
    site_id: int,
    local: str,
    owner_id: int,
    ip: str,
    address: str,
) -> None:
    address = mail._destination(address, "", set())
    try:
        panel = domain_key(settings.panel_domain)
    except (UnicodeError, ValueError):
        raise SubmissionFailed("The client panel hostname is unavailable.") from None
    token = token_hex(32)
    now = int(time())
    db.rollback()
    with write_transaction(db):
        site, account_id, item = _owned(db, site_id, local, owner_id)
        list_address = f"{local}@{site.domain}"
        member_local, _, member_domain = address.partition("@")
        if (
            member_local.partition("+")[0].lower() == local
            and member_domain == site.domain
        ):
            raise mail.InvalidMail("A list cannot subscribe to itself.")
        existing = db.get(MailListMember, (item.generation, item.id, address))
        if existing is not None and existing.token_digest is None:
            raise mail.MailConflict("This address is already subscribed.")
        db.execute(
            delete(MailListMember).where(
                MailListMember.generation == item.generation,
                MailListMember.list_id == item.id,
                MailListMember.expires_at <= now,
            )
        )
        count = db.scalar(
            select(func.count())
            .select_from(MailListMember)
            .where(
                MailListMember.generation == item.generation,
                MailListMember.list_id == item.id,
            )
        )
        if (existing is None or (existing.expires_at or 0) <= now) and (
            count or 0
        ) >= MAX_MEMBERS:
            raise mail.MailConflict("This list has reached its member limit.")
        client_budgets.reserve(db, account_id, "mail_list_invite")
        db.merge(
            MailListMember(
                generation=item.generation,
                list_id=item.id,
                address=address,
                token_digest=_digest(token),
                expires_at=now + INVITATION_LIFETIME,
            )
        )
        audit(
            db,
            "mail.list.invite",
            f"site:{site_id}",
            user_id=owner_id,
            ip=ip,
            details={"list": local},
        )

    url = f"https://{panel}/confirm-mail-list#token={token}"
    try:
        mailer.send_list_invitation(settings, address, list_address, url)
    except mailer.MailError:
        raise SubmissionFailed(
            "The invitation email could not be sent. You can try again."
        ) from None


def _digest(token: str) -> str:
    return sha256(token.encode("ascii")).hexdigest()


def confirm(db: Session, token: str, ip: str) -> bool:
    if TOKEN.fullmatch(token) is None:
        return False
    digest = _digest(token)

    def pending() -> MailListMember | None:
        return db.scalar(
            select(MailListMember).where(
                MailListMember.token_digest == digest,
                MailListMember.expires_at > int(time()),
            )
        )

    # Invalid tokens never acquire the database write lock.
    if pending() is None:
        return False
    db.rollback()
    with write_transaction(db):
        member = pending()
        if member is None:
            return False
        owner = db.get(MailTrackingOwnership, member.generation)
        if owner is None:
            return False
        item = _published(db, owner.site_id, member.generation, list_id=member.list_id)
        if item is None:
            return False
        member.token_digest = None
        member.expires_at = None
        audit(
            db,
            "mail.list.confirm",
            f"site:{owner.site_id}",
            ip=ip,
            details={"list": item.local},
        )
        return True


def remove(
    db: Session, site_id: int, local: str, owner_id: int, ip: str, address: str
) -> None:
    db.rollback()
    with write_transaction(db):
        _, _, item = _owned(db, site_id, local, owner_id)
        member = db.get(
            MailListMember,
            (item.generation, item.id, mail._destination(address, "", set())),
        )
        if member is None:
            raise mail.MailSiteNotFound("Mailing list member not found.")
        db.delete(member)
        audit(
            db,
            "mail.list.remove",
            f"site:{site_id}",
            user_id=owner_id,
            ip=ip,
            details={"list": local},
        )


def _message_parts(raw: bytes) -> tuple[EmailMessage, bytes, str]:
    clean = raw.replace(b"\r\n", b"\n")
    head, separator, body = clean.partition(b"\n\n")
    if not separator or len(head) > MAX_HEADERS or b"\r" in clean or b"\0" in clean:
        raise BadPost("Invalid message format.")
    headers = BytesHeaderParser(policy=policy.default).parsebytes(head + b"\n\n")
    if headers.defects:
        raise BadPost("Invalid message headers.")
    try:
        subject = (
            " ".join(str(headers.get("Subject", "")).split())[:200] or "(no subject)"
        )
    except (ValueError, IndexError, RecursionError):
        raise BadPost("Invalid message subject.") from None
    return headers, body, subject


def _delivery_identity(recipient: str) -> tuple[int, str]:
    address, _, domain = recipient.partition("@")
    match = PIPE_RECIPIENT.fullmatch(address.partition("+")[0])
    if domain != mail.LIST_DOMAIN or match is None or int(match[1]) > 2**63 - 1:
        raise BadPost("Invalid list delivery.")
    return int(match[1]), match[2]


def _delivery_list(
    db: Session, generation: int, list_id: str
) -> tuple[Site, mail.MailingList] | None:
    owner = db.get(MailTrackingOwnership, generation)
    if owner is None:
        return None
    item = _published(db, owner.site_id, generation, list_id=list_id)
    if item is None:
        record = db.get(MailSettings, owner.site_id)
        if (
            record is not None
            and db.get(MailDomainAuthorization, owner.site_id) is not None
            and any(
                entry.id == list_id and entry.generation == generation
                for entry in mail.MailConfig.model_validate(record.config).lists
            )
        ):
            # Postfix can see the routes before the API receives the commit receipt.
            raise DeliveryDeferred
        return None
    site = db.get(Site, owner.site_id)
    return (site, item) if site is not None else None


def _check_capacity(
    db: Session, account_id: int, generation: int, list_id: str, now: int
) -> None:
    posts = select(func.count()).select_from(MailListPost)
    list_posts = posts.where(
        MailListPost.generation == generation, MailListPost.list_id == list_id
    )
    account_posts = (
        posts.join(
            MailTrackingOwnership,
            MailTrackingOwnership.generation == MailListPost.generation,
        )
        .join(Site, Site.id == MailTrackingOwnership.site_id)
        .where(Site.account_id == account_id)
    )
    pending = or_(MailListPost.state == "reserved", MailListPost.message.is_not(None))
    if any(
        (db.scalar(query) or 0) >= limit
        for query, limit in (
            (list_posts.where(pending), MAX_PENDING_PER_LIST),
            (account_posts.where(pending), MAX_PENDING_PER_ACCOUNT),
            (account_posts, MAX_RETAINED_PER_ACCOUNT),
        )
    ):
        raise IntakeFull
    recent = MailListPost.received_at > now - 60
    if any(
        (db.scalar(query.where(recent)) or 0) >= limit
        for query, limit in (
            (list_posts, MAX_INTAKE_PER_LIST_PER_MINUTE),
            (account_posts, MAX_INTAKE_PER_ACCOUNT_PER_MINUTE),
        )
    ):
        raise IntakeRateLimited


def _check_loop(headers: EmailMessage, site: Site, item: mail.MailingList) -> None:
    if any(
        name.lower() == "list-id" and value.strip() == f"<{item.local}.{site.domain}>"
        for name, value in headers.raw_items()
    ):
        raise BadPost("Mailing list delivery loop.")


def reserve(db: Session, recipients: set[str], queue_id: str, raw: bytes) -> None:
    with write_transaction(db, busy_timeout_ms=1000):
        reserve_in_transaction(db, recipients, queue_id, raw)


def reserve_in_transaction(
    db: Session, recipients: set[str], queue_id: str, raw: bytes
) -> None:
    if len(raw) > MAX_MESSAGE or QUEUE_ID.fullmatch(queue_id) is None:
        raise BadPost("Invalid list message size or identity.")
    headers, _, subject = _message_parts(raw)
    identities = {_delivery_identity(address) for address in recipients}
    now = int(time())
    for generation, list_id in sorted(identities):
        if db.get(MailListPost, (generation, list_id, queue_id)) is not None:
            continue
        delivery = _delivery_list(db, generation, list_id)
        if delivery is None:
            raise DeliveryDeferred
        site, item = delivery
        _check_loop(headers, site, item)
        _check_capacity(db, site.account_id, generation, list_id, now)
        db.add(
            MailListPost(
                generation=generation,
                list_id=list_id,
                queue_id=queue_id,
                received_at=now,
                subject=subject,
                state="reserved",
                message=raw,
            )
        )
        # Subsequent recipients in this transaction must see this reservation.
        db.flush()


def receive(db: Session, recipient: str, queue_id: str) -> None:
    generation, list_id = _delivery_identity(recipient)
    db.rollback()
    with write_transaction(db, busy_timeout_ms=1000):
        post = db.get(MailListPost, (generation, list_id, queue_id))
        if post is None:
            raise DeliveryDeferred
        if post.state == "reserved":
            post.state = "pending"


def purge_posts(engine: Engine) -> None:
    now = int(time())
    expired = or_(
        MailListPost.received_at <= now - POST_LIFETIME,
        (MailListPost.state == "rejected")
        & (MailListPost.received_at <= now - REJECTED_RETENTION),
    )
    with Session(engine) as db:
        with db.begin():
            due = db.scalar(select(MailListPost.queue_id).where(expired).limit(1))
        if due is not None:
            with write_transaction(db):
                db.execute(delete(MailListPost).where(expired))


async def run_cleanup(engine: Engine, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(purge_posts, engine)
        except SQLAlchemyError:
            logger.warning("Could not purge old mailing list posts.")
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=PURGE_INTERVAL)


def post_content(
    db: Session, site_id: int, local: str, owner_id: int, queue_id: str
) -> bytes:
    _, _, item = _owned(db, site_id, local, owner_id)
    post = db.get(MailListPost, (item.generation, item.id, queue_id))
    if (
        post is None
        or post.state != "pending"
        or post.message is None
        or post.received_at < int(time()) - POST_LIFETIME
    ):
        raise mail.MailSiteNotFound("Pending post not found.")
    return post.message


def _outgoing(raw: bytes, local: str, domain: str) -> bytes:
    original, body, subject = _message_parts(raw)
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = f"{local}@{domain}"
    message["To"] = f"{local}@{domain}"
    message["Subject"] = subject
    message["Date"] = formatdate()
    message["Message-ID"] = make_msgid(domain=domain)
    message["List-Id"] = f"<{local}.{domain}>"
    try:
        for name in (
            "MIME-Version",
            "Content-Type",
            "Content-Transfer-Encoding",
            "Content-Disposition",
        ):
            values = original.get_all(name, [])
            if values:
                if len(values) != 1:
                    raise ValueError
                message[name] = str(values[0])
        return (
            message.as_bytes().partition(b"\r\n\r\n")[0]
            + b"\r\n\r\n"
            + body.replace(b"\n", b"\r\n")
        )
    except (ValueError, IndexError, RecursionError):
        raise BadPost("Invalid MIME headers.") from None


def preview(raw: bytes) -> str:
    headers, body, _ = _message_parts(raw)
    try:
        if headers.get_content_type() != "text/plain":
            return ""
        match headers.get("Content-Transfer-Encoding", "").lower():
            case "base64":
                body = b64decode(body)
            case "quoted-printable":
                body = decodestring(body)
        return body[:8192].decode(
            headers.get_content_charset() or "utf-8", errors="replace"
        )
    except (LookupError, UnicodeError, binascii.Error, ValueError, RecursionError):
        return ""


def _submit(recipients: Sequence[str], message: bytes) -> Submission:
    refused: list[str] = []
    accepted = 0
    entered_data = False
    try:
        with closing(smtplib.SMTP("127.0.0.1", 25, timeout=5)) as smtp:
            smtp.ehlo_or_helo_if_needed()
            options = ["BODY=8BITMIME"] if not message.isascii() else []
            if smtp.mail("", options)[0] != 250:
                return Submission("pending")
            for address in recipients:
                status, _ = smtp.rcpt(address)
                if 500 <= status < 600:
                    refused.append(address)
                elif status in {250, 251, 252}:
                    accepted += 1
                else:
                    # Retry the envelope before any accepted member gets DATA.
                    return Submission("pending", tuple(refused))
            if not accepted:
                return Submission("all_refused", tuple(refused))
            entered_data = True
            status, _ = smtp.data(message)
            if status == 250:
                return Submission("submitted", tuple(refused))
            return Submission(
                "pending" if 400 <= status < 600 else "uncertain", tuple(refused)
            )
    except smtplib.SMTPDataError as exc:
        return Submission(
            "pending" if 400 <= exc.smtp_code < 600 else "uncertain", tuple(refused)
        )
    except OSError:
        return Submission("uncertain" if entered_data else "pending", tuple(refused))


def moderate(
    db: Session,
    site_id: int,
    local: str,
    owner_id: int,
    ip: str,
    queue_id: str,
    approve: bool,
) -> ModerationResult:
    db.rollback()
    with write_transaction(db):
        site, account_id, item = _owned(db, site_id, local, owner_id)
        key = (item.generation, item.id, queue_id)
        post = db.get(MailListPost, key)
        if (
            post is None
            or post.message is None
            or post.state != "pending"
            or post.received_at < int(time()) - POST_LIFETIME
        ):
            raise mail.MailSiteNotFound("Pending post not found.")
        if approve:
            addresses = list(
                db.scalars(
                    select(MailListMember.address).where(
                        MailListMember.generation == item.generation,
                        MailListMember.list_id == item.id,
                        MailListMember.token_digest.is_(None),
                    )
                )
            )
            if not addresses:
                raise mail.MailConflict("The list has no confirmed members.")
            try:
                message = _outgoing(post.message, local, site.domain)
            except BadPost as exc:
                raise mail.InvalidMail(str(exc)) from None
            client_budgets.reserve(db, account_id, "mail_list_approve")
            # A crash or disconnect during DATA can leave the outcome unknown.
            # Claim before sending so another moderator cannot send it again.
            post.state = "uncertain"
        else:
            client_budgets.reserve(db, account_id, "mail_list_reject")
            post.state = "rejected"
            post.message = None
        audit(
            db,
            "mail.list.approve" if approve else "mail.list.reject",
            f"site:{site_id}",
            user_id=owner_id,
            ip=ip,
            details={"list": local, "queue_id": queue_id}
            if approve
            else {"list": local},
        )

    if not approve:
        return ModerationResult(refused_members=())
    outcome = _submit(addresses, message)
    with write_transaction(db):
        post = db.get(MailListPost, key)
        if post is not None:
            post.state = "pending" if outcome.state == "all_refused" else outcome.state
            if post.state != "pending":
                post.message = None
    if outcome.state != "submitted":
        refused = (
            f" Permanently refused members: {', '.join(outcome.refused)}."
            if outcome.refused
            else ""
        )
        if outcome.state == "all_refused":
            raise mail.MailConflict(
                "Postfix accepted zero members. Update the list membership before approving the post."
                + refused
            )
        explanation = {
            "pending": "Postfix did not accept the post. You can retry approval.",
            "uncertain": "Postfix did not confirm submission. Check the delivery status before reposting.",
        }
        raise SubmissionFailed(explanation[outcome.state] + refused)
    return ModerationResult(refused_members=outcome.refused)
