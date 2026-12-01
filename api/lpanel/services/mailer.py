import asyncio
import fcntl
import logging
import os
import smtplib
from contextlib import closing, suppress
from datetime import UTC, datetime, timedelta
from email.errors import CharsetError, HeaderParseError
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

from jinja2 import (
    Environment,
    PackageLoader,
    StrictUndefined,
    TemplateError,
    select_autoescape,
)
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.models import OutboxEmail
from lpanel.services.auth import email_token_for_delivery, utcnow

MAX_ATTEMPTS = 5
INITIAL_RETRY_SECONDS = 60
SMTP_TIMEOUT = 5.0
POLL_INTERVAL = 1.0

logger = logging.getLogger(__name__)
templates = Environment(
    loader=PackageLoader("lpanel", "templates/mail"),
    autoescape=select_autoescape(default_for_string=False),
    undefined=StrictUndefined,
    keep_trailing_newline=True,
)
SUBJECTS = {
    "verify_email": "Verify your Lpanel email address",
    "password_reset": "Reset your Lpanel password",
    "order_received": "Your Lpanel order was received",
    "order_approved": "Your Lpanel order was approved",
    "order_rejected": "Your Lpanel order was rejected",
}
AUTH_PATHS = {"verify_email": "verify-email", "password_reset": "reset-password"}


class MailError(Exception):
    """A mail failure with a message safe to store or display."""


class SMTPDeliveryError(MailError):
    """The relay did not confirm acceptance."""


def mailbox_address(value: str, label: str) -> Address:
    try:
        address = Address(addr_spec=value)
    except (CharsetError, HeaderParseError, ValueError):
        raise MailError(f"{label} must be a single email address.") from None
    if not address.username or not address.domain:
        raise MailError(f"{label} must be a single email address.")
    return address


def _validate_relay(settings: Settings) -> Address:
    if (
        not settings.smtp_host
        or any(char.isspace() or not char.isprintable() for char in settings.smtp_host)
        or not 0 < settings.smtp_port <= 65535
    ):
        raise MailError("Configure LPANEL_SMTP_HOST and LPANEL_SMTP_PORT.")
    return mailbox_address(settings.smtp_from, "LPANEL_SMTP_FROM")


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
    return f"{origin}/{path}#token={token}"


def _render(settings: Settings, email: OutboxEmail, sender: Address) -> EmailMessage:
    """Render auth mail from its nonce, or order mail from its primary domain."""
    subject = SUBJECTS.get(email.template)
    if subject is None:
        raise MailError("Unknown email template.")
    if not isinstance(email.context, dict):
        raise MailError("Email template context is invalid.")
    context = {"name": "", **email.context}
    path = AUTH_PATHS.get(email.template)
    if path is not None:
        context["action_url"] = _auth_url(settings, context, path)
    if email.template == "order_approved":
        if not settings.panel_domain:
            raise MailError("LPANEL_PANEL_DOMAIN is required for order approval mail.")
        context["panel_url"] = f"https://{settings.panel_domain}/"
    try:
        text = templates.get_template(f"{email.template}.txt").render(context)
        html = templates.get_template(f"{email.template}.html").render(context)
        message = _message(sender, email.to, subject, text)
        message.add_alternative(html, subtype="html")
    except (TemplateError, UnicodeError):
        raise MailError("Email template could not be rendered.") from None
    return message


def _send(settings: Settings, message: EmailMessage) -> None:
    try:
        with closing(
            smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=SMTP_TIMEOUT)
        ) as smtp:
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


def send_test(settings: Settings, to: str) -> None:
    """Send a diagnostic message and report whether the relay accepted it."""
    sender = _validate_relay(settings)
    message = _message(
        sender, to, "Lpanel test email", "This is a test of the Lpanel SMTP relay."
    )
    _send(settings, message)


def _record_failure(email: OutboxEmail, error: str, *, retry: bool) -> None:
    email.last_error = error
    if retry and email.attempts < MAX_ATTEMPTS:
        delay = INITIAL_RETRY_SECONDS * 2 ** (email.attempts - 1)
        email.next_attempt_at = utcnow() + timedelta(seconds=delay)
        email.status = "queued"
    else:
        email.next_attempt_at = None
        email.status = "failed"


def _process_due(engine: Engine, settings: Settings, sender: Address) -> bool:
    with Session(engine, expire_on_commit=False) as db:
        with db.begin():
            due = (OutboxEmail.status == "queued") & (
                OutboxEmail.next_attempt_at.is_(None)
                | (OutboxEmail.next_attempt_at <= utcnow())
            )
            email = db.scalar(
                select(OutboxEmail)
                .where((OutboxEmail.status == "sending") | due)
                .order_by(OutboxEmail.status.desc(), OutboxEmail.id)
                .limit(1)
            )
        if email is None:
            return False
        with db.begin():
            if email.status == "sending":
                _record_failure(email, "Email delivery was interrupted.", retry=True)
                return True
            if email.attempts >= MAX_ATTEMPTS:
                _record_failure(email, "Email attempt limit reached.", retry=False)
                return True
            email.status = "sending"
            email.attempts += 1
            email.next_attempt_at = None

        # Commit the claim before SMTP and release SQLite locks during delivery.
        try:
            _send(settings, _render(settings, email, sender))
        except MailError as exc:
            with db.begin():
                _record_failure(
                    email, str(exc), retry=isinstance(exc, SMTPDeliveryError)
                )
        else:
            with db.begin():
                email.status = "sent"
                email.sent_at = utcnow()
                email.last_error = None
        return True


def process_next(engine: Engine, settings: Settings, lock_path: Path) -> bool:
    sender = _validate_relay(settings)
    # Separate API processes share the same lock, including during SMTP and
    # outcome writes. A released lock makes an interrupted claim recoverable.
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return _process_due(engine, settings, sender)
    finally:
        os.close(fd)


async def run_worker(
    engine: Engine, database_path: Path, settings: Settings, stop: asyncio.Event
) -> None:
    if not settings.smtp_from:
        return
    database_path = database_path.resolve()
    lock_path = database_path.with_name(f"{database_path.name}.mail")
    while not stop.is_set():
        try:
            if await asyncio.to_thread(process_next, engine, settings, lock_path):
                continue
        except MailError as exc:
            logger.error("Mail worker disabled: %s", exc)
            return
        except (OSError, SQLAlchemyError) as exc:
            logger.error("Mail queue operation failed (%s)", type(exc).__name__)
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL)
