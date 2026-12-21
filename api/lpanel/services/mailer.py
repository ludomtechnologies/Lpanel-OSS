import asyncio
import fcntl
import logging
import os
import smtplib
from contextlib import closing, suppress
from datetime import UTC, datetime, timedelta
from email.errors import CharsetError, HeaderParseError, NonASCIILocalPartDefect
from email.headerregistry import Address, AddressHeader, HeaderRegistry
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from ipaddress import ip_address
from pathlib import Path
from time import monotonic, sleep

import idna
from jinja2 import (
    Environment,
    PackageLoader,
    StrictUndefined,
    TemplateError,
    select_autoescape,
)
from sqlalchemy import ColumnElement, Engine, and_, case, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.config import DEFAULT_BRAND_NAME, Settings
from lpanel.db import write_transaction
from lpanel.models import AccountInvitation, OutboxEmail, Setting
from lpanel.services.auth import email_token_for_delivery, token_hash, utcnow

MAX_ATTEMPTS = 5
INITIAL_RETRY_SECONDS = 60
SMTP_TIMEOUT = 5.0
POLL_INTERVAL = 1.0
MAX_RESTART_DELAY = 30.0
OUTCOME_WRITE_ATTEMPTS = 3
OUTCOME_RETRY_DELAY = 0.1
OUTCOME_WRITE_BUDGET = 3.0
OUTCOME_MAX_BUSY_TIMEOUT = 0.5

logger = logging.getLogger(__name__)
templates = Environment(
    loader=PackageLoader("lpanel", "templates/mail"),
    autoescape=select_autoescape(default_for_string=False),
    undefined=StrictUndefined,
    keep_trailing_newline=True,
)
SUBJECTS = {
    "verify_email": "Verify your {brand} email address",
    "password_reset": "Reset your {brand} password",
    "billing_reminder": "Hosting invoice reminder from {brand}",
    "order_received": "Your {brand} order was received",
    "order_approved": "Your {brand} order was approved",
    "order_rejected": "Your {brand} order was rejected",
    "hosting_quota_reached": "{brand} hosting quota reached",
    "disk_quota_exceeded": "{brand} account over disk quota",
    "disk_quota_recovered": "{brand} account back within disk quota",
    "guard_findings": "{brand} Guard found files that need review",
    "monitoring_threshold": "{brand} server resource alert",
    "cpanel_mail_reset": "Set passwords for your imported {brand} mailboxes",
}
AUTH_PATHS = {"verify_email": "verify-email", "password_reset": "reset-password"}
SIGNUP_QUEUE_LIMIT = 100
INVITATION_QUEUE_LIMIT = 100
ADMIN_INVITATION_QUEUE_LIMIT = 100
INVITATION_UNAVAILABLE = "Invitation is no longer pending."


def signup_mail() -> ColumnElement[bool]:
    return and_(
        OutboxEmail.template == "verify_email",
        OutboxEmail.context["signup"].as_boolean().is_(True),
    )


def invitation_mail() -> ColumnElement[bool]:
    return and_(
        OutboxEmail.template == "verify_email",
        OutboxEmail.context["invitation"].as_boolean().is_(True),
    )


def cancel_invitation_mail(db: Session, address: str) -> None:
    db.execute(
        update(OutboxEmail)
        .where(
            OutboxEmail.to == address,
            OutboxEmail.status.in_(("queued", "sending")),
            invitation_mail(),
        )
        .values(
            status="failed", next_attempt_at=None, last_error=INVITATION_UNAVAILABLE
        )
    )


def invitation_queue_full(db: Session, *, admin_invite: bool) -> bool:
    admin_mail = OutboxEmail.context["reseller_invitation"].as_boolean()
    # Treat rows without the admin marker as client invitations.
    if admin_invite:
        category = admin_mail.is_(True)
        limit = ADMIN_INVITATION_QUEUE_LIMIT
    else:
        category = admin_mail.is_not(True)
        limit = INVITATION_QUEUE_LIMIT
    return (
        db.scalar(
            select(OutboxEmail.id)
            .where(
                OutboxEmail.status.in_(("queued", "sending")),
                invitation_mail(),
                category,
            )
            .offset(limit - 1)
            .limit(1)
        )
        is not None
    )


def signup_queue_full(db: Session) -> bool:
    return (
        db.scalar(
            select(OutboxEmail.id)
            .where(OutboxEmail.status.in_(("queued", "sending")), signup_mail())
            .offset(SIGNUP_QUEUE_LIMIT - 1)
            .limit(1)
        )
        is not None
    )


class MailError(Exception):
    """A mail failure with a message safe to store or display."""


class SMTPDeliveryError(MailError):
    """The relay did not confirm acceptance."""


class RelayConfigError(MailError):
    """Mail cannot be claimed until the relay configuration is corrected."""


def mailbox_address(value: str, label: str) -> Address:
    invalid = f"{label} must be a single email address."
    if not value or not value.isprintable():
        raise MailError(invalid)
    try:
        try:
            address = Address(addr_spec=value)
        except NonASCIILocalPartDefect:
            # Allow SMTPUTF8 for a single existing addr-spec. The relay must
            # advertise support before smtplib sends an international envelope.
            parsed = HeaderRegistry()("To", value)
            if (
                not isinstance(parsed, AddressHeader)
                or len(parsed.addresses) != 1
                or any(
                    not isinstance(d, NonASCIILocalPartDefect) for d in parsed.defects
                )
                or parsed.addresses[0].addr_spec != value
            ):
                raise MailError(invalid) from None
            address = parsed.addresses[0]
    except (CharsetError, HeaderParseError, IndexError, ValueError):
        # Older email parsers can index past the end of an incomplete addr-spec.
        raise MailError(invalid) from None
    if not address.username or not address.domain:
        raise MailError(invalid)
    return address


def validate_relay(settings: Settings) -> tuple[str, Address]:
    host = settings.smtp_host
    if any(char.isspace() or not char.isprintable() for char in host):
        raise RelayConfigError("Configure a valid LPANEL_SMTP_HOST.")
    try:
        ip_address(host)
    except ValueError:
        try:
            host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii")
        except UnicodeError:
            raise RelayConfigError("Configure a valid LPANEL_SMTP_HOST.") from None
    if not 0 < settings.smtp_port <= 65535:
        raise RelayConfigError("Configure a valid LPANEL_SMTP_PORT.")
    try:
        sender = mailbox_address(settings.smtp_from, "LPANEL_SMTP_FROM")
        if not sender.username.isascii():
            raise MailError("LPANEL_SMTP_FROM must use an ASCII local part.")
        if not sender.domain.isascii():
            sender = Address(
                username=sender.username,
                domain=idna.encode(sender.domain, uts46=True, std3_rules=True).decode(
                    "ascii"
                ),
            )
    except MailError as exc:
        raise RelayConfigError(str(exc)) from None
    except UnicodeError:
        raise RelayConfigError("Configure a valid LPANEL_SMTP_FROM domain.") from None
    return host, sender


def _message(sender: Address, to: str, subject: str, text: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = mailbox_address(to, "Recipient")
    message["Subject"] = subject
    message["Date"] = formatdate()
    message["Message-ID"] = make_msgid()
    message.set_content(text)
    return message


def _auth_url(settings: Settings, context: dict[str, object], path: str) -> str:
    nonce = context.get("token_nonce")
    expiry = context.get("expires_at")
    origin = context.get("panel_url")
    origins = {
        f"https://{domain}"
        for domain in (settings.admin_domain, settings.panel_domain)
        if domain
    }
    secret = settings.secret_key.get_secret_value()
    if (
        not secret
        or not isinstance(nonce, str)
        or not isinstance(expiry, str)
        or not isinstance(origin, str)
        or origin not in origins
    ):
        raise MailError("Email token delivery data is invalid.")
    try:
        expires_at = datetime.fromisoformat(expiry)
    except ValueError:
        raise MailError("Email token delivery data is invalid.") from None
    if expires_at.tzinfo is None:
        raise MailError("Email token delivery data is invalid.")
    if expires_at <= datetime.now(UTC):
        raise MailError("Email token expired before delivery.")
    token = email_token_for_delivery(secret, nonce)
    fragment_key = "signup" if context.get("signup") is True else "token"
    return f"{origin}/{path}#{fragment_key}={token}"


def _render(
    settings: Settings,
    email: OutboxEmail,
    sender: Address,
    *,
    brand: str | None = None,
) -> EmailMessage:
    """Render a queued message using the data needed by its template."""
    subject = SUBJECTS.get(email.template)
    if subject is None:
        raise MailError("Unknown email template.")
    if not isinstance(email.context, dict):
        raise MailError("Email template context is invalid.")
    brand = (settings.brand_name if brand is None else brand).strip()
    if not brand.isprintable():
        brand = DEFAULT_BRAND_NAME
    context = {"name": "", **email.context, "brand": brand}
    path = AUTH_PATHS.get(email.template)
    if email.template == "verify_email" and context.get("confirm_order") is True:
        path = "confirm-order"
    if path is not None:
        context["action_url"] = _auth_url(settings, context, path)
    if email.template == "billing_reminder":
        if not settings.panel_domain:
            raise MailError("LPANEL_PANEL_DOMAIN is required for billing mail.")
        context["panel_url"] = f"https://{settings.panel_domain}/billing"
    if email.template == "order_approved":
        if not settings.panel_domain:
            raise MailError("LPANEL_PANEL_DOMAIN is required for order approval mail.")
        context["panel_url"] = f"https://{settings.panel_domain}/"
    try:
        text = templates.get_template(f"{email.template}.txt").render(context)
        html = templates.get_template(f"{email.template}.html").render(context)
        message = _message(sender, email.to, subject.format(brand=brand), text)
        message.add_alternative(html, subtype="html")
    except (TemplateError, UnicodeError):
        raise MailError("Email template could not be rendered.") from None
    return message


def _send(host: str, port: int, message: EmailMessage) -> None:
    try:
        with closing(smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT)) as smtp:
            smtp.send_message(message)
            # DATA has been accepted. A disconnect during QUIT is harmless.
            with suppress(OSError):
                smtp.quit()
    except smtplib.SMTPResponseException as exc:
        raise SMTPDeliveryError(
            f"SMTP relay returned status {exc.smtp_code}."
        ) from None
    except smtplib.SMTPRecipientsRefused:
        raise SMTPDeliveryError("SMTP relay refused the recipient.") from None
    except OSError:
        raise SMTPDeliveryError("Could not deliver mail to the SMTP relay.") from None


def send_notification(settings: Settings, to: str, subject: str, text: str) -> None:
    host, sender = validate_relay(settings)
    _send(host, settings.smtp_port, _message(sender, to, subject, text))


def send_test(settings: Settings, to: str) -> None:
    """Send a diagnostic message and report whether the relay accepted it."""
    host, sender = validate_relay(settings)
    message = _message(
        sender,
        to,
        "LUDOM PANEL test email",
        "This is a test of the LUDOM PANEL SMTP relay.",
    )
    _send(host, settings.smtp_port, message)


def send_list_invitation(settings: Settings, to: str, address: str, url: str) -> None:
    host, sender = validate_relay(settings)
    message = _message(
        sender,
        to,
        f"Confirm your subscription to {address}",
        f"You were invited to subscribe to {address}.\n\n"
        f"To receive its messages, confirm your subscription within 48 hours:\n{url}\n\n"
        "If you did not expect this invitation, you can ignore it.",
    )
    _send(host, settings.smtp_port, message)


def _record_failure(email: OutboxEmail, error: str, *, retry: bool) -> None:
    email.last_error = error
    if retry and email.attempts < MAX_ATTEMPTS:
        delay = INITIAL_RETRY_SECONDS * 2 ** (email.attempts - 1)
        email.next_attempt_at = utcnow() + timedelta(seconds=delay)
        email.status = "queued"
    else:
        email.next_attempt_at = None
        email.status = "failed"


def _record_outcome(
    email: OutboxEmail, delivered_at: datetime, error: str | None, *, retry: bool
) -> None:
    if error is None:
        email.status = "sent"
        email.sent_at = delivered_at
        email.last_error = None
    else:
        _record_failure(email, error, retry=retry)


def _save_outcome(
    db: Session,
    email_id: int,
    delivery_attempt: int,
    error: str | None,
    *,
    retry: bool = False,
) -> None:
    delivered_at = utcnow()
    deadline = monotonic() + OUTCOME_WRITE_BUDGET
    for attempt in range(OUTCOME_WRITE_ATTEMPTS):
        # SQLite can wait for a writer at both BEGIN and COMMIT.
        busy_timeout = min(OUTCOME_MAX_BUSY_TIMEOUT, (deadline - monotonic()) / 2)
        try:
            with write_transaction(
                db, busy_timeout_ms=max(0, int(busy_timeout * 1000))
            ):
                email = db.get(OutboxEmail, email_id, populate_existing=True)
                if (
                    email is None
                    or email.status != "sending"
                    or email.attempts != delivery_attempt
                ):
                    return
                _record_outcome(email, delivered_at, error, retry=retry)
        except SQLAlchemyError:
            if (
                attempt == OUTCOME_WRITE_ATTEMPTS - 1
                or monotonic() + OUTCOME_RETRY_DELAY >= deadline
            ):
                raise
            sleep(OUTCOME_RETRY_DELAY)
            if monotonic() >= deadline:
                raise
        else:
            return


def _deliver(
    settings: Settings,
    host: str,
    sender: Address,
    email: OutboxEmail,
    brand: str | None,
) -> tuple[str | None, bool]:
    try:
        _send(host, settings.smtp_port, _render(settings, email, sender, brand=brand))
    except MailError as exc:
        return str(exc), isinstance(exc, SMTPDeliveryError)
    except Exception as exc:  # noqa: BLE001 - Unexpected row errors are retryable.
        logger.warning(
            "Unexpected delivery error for outbox row %s (%s)",
            email.id,
            type(exc).__name__,
        )
        return "Unexpected email delivery error.", True
    return None, False


def _invitation_pending(db: Session, settings: Settings, email: OutboxEmail) -> bool:
    nonce = email.context.get("token_nonce")
    if not isinstance(nonce, str):
        return False
    token = email_token_for_delivery(settings.secret_key.get_secret_value(), nonce)
    return (
        db.scalar(
            select(AccountInvitation.id).where(
                AccountInvitation.token_hash == token_hash(token),
                AccountInvitation.email == email.to,
                AccountInvitation.expires_at > utcnow(),
            )
        )
        is not None
    )


def _process_due(
    engine: Engine, settings: Settings, host: str, sender: Address
) -> bool:
    with Session(engine, expire_on_commit=False) as db:
        with db.begin():
            due = (OutboxEmail.status == "queued") & (
                OutboxEmail.next_attempt_at.is_(None)
                | (OutboxEmail.next_attempt_at <= utcnow())
            )
            email_id = db.scalar(
                select(OutboxEmail.id)
                .where((OutboxEmail.status == "sending") | due)
                .order_by(
                    OutboxEmail.status.desc(),
                    case(
                        (invitation_mail(), 2),
                        (signup_mail(), 1),
                        (OutboxEmail.template.in_(AUTH_PATHS), 0),
                        else_=1,
                    ),
                    OutboxEmail.id,
                )
                .limit(1)
            )
        if email_id is None:
            return False
        with write_transaction(db):
            email = db.get(OutboxEmail, email_id)
            if email is None or email.status not in ("queued", "sending"):
                return True
            is_invitation = (
                email.template == "verify_email"
                and isinstance(email.context, dict)
                and email.context.get("invitation") is True
            )
            if is_invitation and not _invitation_pending(db, settings, email):
                _record_failure(email, INVITATION_UNAVAILABLE, retry=False)
                return True
            if email.template == "billing_reminder":
                from lpanel.services import billing_dunning

                invoice_id = email.context.get("invoice_id")
                if not isinstance(
                    invoice_id, int
                ) or not billing_dunning.notice_pending(db, invoice_id, email.to):
                    _record_failure(
                        email, "Billing reminder is no longer due.", retry=False
                    )
                    return True
            if email.status == "sending":
                # SMTP may already have accepted an interrupted invitation.
                _record_failure(
                    email, "Email delivery was interrupted.", retry=not is_invitation
                )
                return True
            if email.attempts >= MAX_ATTEMPTS:
                _record_failure(email, "Email attempt limit reached.", retry=False)
                return True
            stored_brand = db.get(Setting, "brand_name")
            brand = stored_brand.value if stored_brand is not None else None
            email.status = "sending"
            email.attempts += 1
            email.next_attempt_at = None

        # The claim is committed. Revocation can proceed during SMTP, and a
        # revoked token will fail at redemption even if the relay accepts it.
        db.expunge(email)
        error, retry = _deliver(
            settings, host, sender, email, brand if isinstance(brand, str) else None
        )
        _save_outcome(db, email_id, email.attempts, error, retry=retry)
        return True


def process_next(engine: Engine, settings: Settings, lock_path: Path) -> bool:
    host, sender = validate_relay(settings)
    # Separate API processes share the same lock, including during SMTP and
    # outcome writes. A released lock makes an interrupted claim recoverable.
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return _process_due(engine, settings, host, sender)
    finally:
        os.close(fd)


async def run_worker(
    engine: Engine, database_path: Path, settings: Settings, stop: asyncio.Event
) -> None:
    database_path = database_path.resolve()
    lock_path = database_path.with_name(f"{database_path.name}.mail")
    while not stop.is_set():
        try:
            if await asyncio.to_thread(process_next, engine, settings, lock_path):
                continue
        except (OSError, SQLAlchemyError) as exc:
            logger.error("Mail queue operation failed (%s)", type(exc).__name__)
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL)


async def supervise_worker(
    engine: Engine, database_path: Path, settings: Settings, stop: asyncio.Event
) -> None:
    delay = POLL_INTERVAL
    while not stop.is_set():
        try:
            await run_worker(engine, database_path, settings, stop)
        except RelayConfigError as exc:
            logger.error("Mail worker disabled: %s", exc)
            return
        except Exception as exc:  # noqa: BLE001 - Supervise unexpected worker failures.
            logger.error("Mail worker crashed (%s)", type(exc).__name__)
        else:
            if stop.is_set():
                return
            logger.error("Mail worker exited unexpectedly")
        logger.info("Restarting mail worker in %g seconds", delay)
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=delay)
        delay = min(delay * 2, MAX_RESTART_DELAY)
