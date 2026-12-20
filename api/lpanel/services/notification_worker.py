import asyncio
import json
import logging
import ssl
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from cryptography.fernet import InvalidToken
from pydantic import ValidationError
from sqlalchemy import Engine, delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license import release_version
from lpanel.models import Account, NotificationDelivery, NotificationPreference, User
from lpanel.services import (
    mailer,
    system,
)
from lpanel.services import (
    notification_channels as transport,
)
from lpanel.services import (
    notifications as bus,
)
from lpanel.services import ssl as certificates
from lpanel.services.backup_targets import cipher
from lpanel.services.jobs import run_db_operation
from lpanel.services.public_network import PublicResolver

logger = logging.getLogger(__name__)
RETRIES = (60, 300, 1800)
MAX_ATTEMPTS = 1 + len(RETRIES)
LEASE = timedelta(minutes=2)
RETENTION = timedelta(days=30)
SLOTS = 4


@dataclass(frozen=True)
class Attempt:
    id: int
    user_id: int
    number: int
    channel: str
    kind: bus.EventKind
    message: str
    created_at: datetime
    destination: str = field(repr=False)


def _destination(
    db: Session, row: NotificationDelivery, settings: Settings
) -> str | None:
    user = db.get(User, row.user_id)
    if user is None or user.status != "active" or user.role != row.role:
        return None
    if row.account_id is not None:
        account = db.get(Account, row.account_id)
        if (
            account is None
            or account.deletion_pending
            or (user.role != "admin" and account.owner_user_id != user.id)
        ):
            return None
    saved = db.get(NotificationPreference, row.user_id)
    default = bus.defaults(db)
    if not bus.enabled(saved, default, bus.EventKind(row.kind)):
        return None
    if not bus.channels(saved, default).get(row.channel):
        return None
    if row.channel == "email":
        return bus.email_address(user, settings.admin_email)
    if saved is None:
        return None
    return saved.telegram if row.channel == "telegram" else saved.webhook


def claim(engine: Engine, settings: Settings) -> list[Attempt]:
    current = bus.now()
    due = (
        select(NotificationDelivery)
        .where(NotificationDelivery.due_at <= current)
        .order_by(NotificationDelivery.due_at, NotificationDelivery.id)
        .limit(SLOTS)
    )
    with Session(engine) as db:
        if db.scalar(due.with_only_columns(NotificationDelivery.id).limit(1)) is None:
            return []
    attempts = []
    with Session(engine) as db, write_transaction(db):
        for row in db.scalars(due):
            destination = _destination(db, row, settings)
            if row.attempts >= MAX_ATTEMPTS:
                row.status = "failed"
                row.last_error = "The last delivery was interrupted."
            elif destination is None:
                row.status = "cancelled"
                row.last_error = "The recipient or channel is no longer available."
            else:
                row.status = "sending"
                row.attempts += 1
                row.due_at = current + LEASE
                attempts.append(
                    Attempt(
                        row.id,
                        row.user_id,
                        row.attempts,
                        row.channel,
                        bus.EventKind(row.kind),
                        row.message,
                        row.created_at,
                        destination,
                    )
                )
                continue
            row.due_at = None
            row.finished_at = current
            _promote_waiting(db, row, current)
    return attempts


def _promote_waiting(
    db: Session, finished: NotificationDelivery, current: datetime
) -> None:
    waiting = db.scalar(
        select(NotificationDelivery)
        .where(
            NotificationDelivery.user_id == finished.user_id,
            NotificationDelivery.channel == finished.channel,
            bus.queue_kinds(finished.kind in bus.ADMIN_ONLY),
            NotificationDelivery.status == "queued",
            NotificationDelivery.due_at.is_(None),
        )
        .order_by(NotificationDelivery.id)
        .limit(1)
    )
    if waiting is not None:
        waiting.due_at = current
        waiting.last_error = None


def finish(
    engine: Engine, attempt: Attempt, error: transport.DeliveryError | None
) -> None:
    with Session(engine) as db, write_transaction(db):
        row = db.get(NotificationDelivery, attempt.id)
        if row is None or row.status != "sending" or row.attempts != attempt.number:
            return
        current = bus.now()
        row.last_error = str(error) if error else None
        if error is not None and error.retry and row.attempts < MAX_ATTEMPTS:
            row.status = "queued"
            row.due_at = current + timedelta(seconds=RETRIES[row.attempts - 1])
        else:
            row.status = "failed" if error else "sent"
            row.due_at = None
            row.finished_at = current
            _promote_waiting(db, row, current)


def _local_addresses(settings: Settings) -> frozenset[str]:
    addresses = set()
    for value in (
        settings.public_ip,
        settings.private_ips,
        settings.dedicated_ips,
    ):
        for address in value.split():
            with suppress(ValueError):
                addresses.add(str(ip_address(address)))
    return frozenset(addresses)


async def deliver(
    settings: Settings,
    attempt: Attempt,
    resolver: PublicResolver,
    tls: ssl.SSLContext,
) -> None:
    if attempt.channel == "email":
        try:
            await asyncio.to_thread(
                mailer.send_notification,
                settings,
                attempt.destination,
                bus.EVENT_LABELS[attempt.kind],
                attempt.message,
            )
        except mailer.MailError as exc:
            raise transport.DeliveryError(
                "Could not deliver to the SMTP relay.",
                retry=isinstance(exc, mailer.SMTPDeliveryError),
            ) from None
        return

    blobs = cipher(
        settings.secret_key.get_secret_value(),
        bus.credential_purpose(attempt.user_id, attempt.channel),
    )
    try:
        config = blobs.decrypt(attempt.destination.encode("ascii"))
        if attempt.channel == "telegram":
            telegram = bus.TelegramCredential.model_validate_json(config)
            webhook = None
        else:
            webhook = bus.WebhookCredential.model_validate_json(config)
    except (InvalidToken, ValidationError, UnicodeError):
        raise transport.DeliveryError(
            "The channel credentials could not be read. Save them again.",
            retry=False,
        ) from None

    if webhook is None:
        endpoint = transport.Endpoint(
            transport.TELEGRAM_HOST,
            443,
            transport.TELEGRAM_HOST,
            f"/bot{telegram.token}/sendMessage",
        )
        payload = json.dumps(
            {
                "chat_id": telegram.chat_id,
                "text": f"{bus.EVENT_LABELS[attempt.kind]}\n\n{attempt.message}",
                "link_preview_options": {"is_disabled": True},
            },
            ensure_ascii=False,
        ).encode()
        headers = []
    else:
        try:
            endpoint = transport.webhook_endpoint(webhook.url)
        except ValueError:
            raise transport.DeliveryError(
                "The webhook URL is no longer valid.",
                retry=False,
            ) from None
        payload = json.dumps(
            {
                "id": str(attempt.id),
                "event": attempt.kind,
                "message": attempt.message,
                "occurred_at": attempt.created_at.replace(tzinfo=UTC).isoformat(),
            },
            ensure_ascii=False,
        ).encode()
        headers = [
            ("X-Lpanel-Signature", transport.webhook_signature(webhook.secret, payload))
        ]

    await transport.post(
        endpoint,
        resolver,
        tls,
        attempt.user_id,
        payload,
        headers,
        telegram=webhook is None,
        local_addresses=_local_addresses(settings),
    )


async def _perform(
    engine: Engine,
    settings: Settings,
    attempt: Attempt,
    resolver: PublicResolver,
    tls: ssl.SSLContext,
) -> None:
    error: transport.DeliveryError | None
    try:
        await deliver(settings, attempt, resolver, tls)
    except transport.DeliveryError as exc:
        error = exc
    except Exception as exc:  # noqa: BLE001 - Keep unexpected provider errors secret.
        logger.warning(
            "Unexpected notification delivery error (%s)", type(exc).__name__
        )
        error = transport.DeliveryError("An unexpected delivery error occurred.")
    else:
        error = None
    await run_db_operation(finish, engine, attempt, error)


def _poll_update(engine: Engine) -> None:
    status = system.read_update_status(
        system.UPDATE_STATUS_FILE, system.UpdateStatus, require_updater_owner=True
    )
    if status is None or status.state != "available" or not status.latest:
        return
    if status.latest == release_version():
        return
    with Session(engine) as db, write_transaction(db):
        bus.publish(
            db,
            bus.EventKind.UPDATE_AVAILABLE,
            "panel",
            status.latest,
            f"Panel version {status.latest} is available.",
        )


def _prune(engine: Engine) -> None:
    with Session(engine) as db, write_transaction(db):
        db.execute(
            delete(NotificationDelivery).where(
                NotificationDelivery.created_at < bus.now() - RETENTION,
                NotificationDelivery.finished_at.is_not(None),
            )
        )


async def run(engine: Engine, settings: Settings, stop: asyncio.Event) -> None:
    resolver = PublicResolver(SLOTS)
    tls = ssl.create_default_context()
    loop = asyncio.get_running_loop()
    next_update = next_prune = next_expiry = 0.0
    try:
        while not stop.is_set():
            try:
                current = loop.time()
                if current >= next_update:
                    await run_db_operation(_poll_update, engine)
                    next_update = current + 60
                if current >= next_expiry:
                    await run_db_operation(certificates.publish_expirations, engine)
                    next_expiry = current + 3600
                if current >= next_prune:
                    await run_db_operation(_prune, engine)
                    next_prune = current + 3600
                attempts = await run_db_operation(claim, engine, settings)
                if attempts:
                    # Let the remaining result writes settle if one hits contention.
                    results = await asyncio.gather(
                        *(
                            _perform(engine, settings, item, resolver, tls)
                            for item in attempts
                        ),
                        return_exceptions=True,
                    )
                    for result in results:
                        if isinstance(result, BaseException):
                            raise result
                    continue
            except (OSError, SQLAlchemyError) as exc:
                logger.warning(
                    "Notification queue operation failed (%s)", type(exc).__name__
                )
            with suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=1)
    finally:
        resolver.close()
