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
from ipaddress import ip_address
from pathlib import Path

import idna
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
MAX_RESTART_DELAY = 30.0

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
    "disk_quota_exceeded": "Lpanel account over disk quota",
    "disk_quota_recovered": "Lpanel account back within disk quota",
}
AUTH_PATHS = {"verify_email": "verify-email", "password_reset": "reset-password"}


class MailError(Exception):
    """A mail failure with a message safe to store or display."""


class SMTPDeliveryError(MailError):
    """The relay did not confirm acceptance."""


class RelayConfigError(MailError):
    """Mail cannot be claimed until the relay configuration is corrected."""


def mailbox_address(value: str, label: str) -> Address:
    try:
        address = Address(addr_spec=value)
    except (CharsetError, HeaderParseError, ValueError):
        raise MailError(f"{label} must be a single email address.") from None
    if not address.username or not address.domain:
        raise MailError(f"{label} must be a single email address.")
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
    except MailError as exc:
        raise RelayConfigError(str(exc)) from None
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


def _render(settings: Settings, email: OutboxEmail, sender: Address) -> EmailMessage:
    """Render a queued message using the data needed by its template."""
    subject = SUBJECTS.get(email.template)
    if subject is None:
        raise MailError("Unknown email template.")
    if not isinstance(email.context, dict):
        raise MailError("Email template context is invalid.")
    context = {"name": "", **email.context}
    path = AUTH_PATHS.get(email.template)
    if email.template == "verify_email" and context.get("confirm_order") is True:
        path = "confirm-order"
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


def send_test(settings: Settings, to: str) -> None:
    """Send a diagnostic message and report whether the relay accepted it."""
    host, sender = validate_relay(settings)
    message = _message(
        sender, to, "Lpanel test email", "This is a test of the Lpanel SMTP relay."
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


def _process_due(
    engine: Engine, settings: Settings, host: str, sender: Address
) -> bool:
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
            _send(host, settings.smtp_port, _render(settings, email, sender))
        except MailError as exc:
            with db.begin():
                _record_failure(
                    email, str(exc), retry=isinstance(exc, SMTPDeliveryError)
                )
        except Exception as exc:  # noqa: BLE001 - Unexpected row errors are retryable.
            logger.warning(
                "Unexpected delivery error for outbox row %s (%s)",
                email.id,
                type(exc).__name__,
            )
            with db.begin():
                _record_failure(email, "Unexpected email delivery error.", retry=True)
        else:
            with db.begin():
                email.status = "sent"
                email.sent_at = utcnow()
                email.last_error = None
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
