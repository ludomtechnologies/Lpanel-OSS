import fcntl
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy import and_, case, or_, select, update
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from lpanel.models import (
    Account,
    NotificationDelivery,
    NotificationPreference,
    Setting,
    User,
)
from lpanel.services.audit import audit
from lpanel.services.backup_targets import cipher
from lpanel.services.notification_channels import webhook_endpoint

DEFAULTS = "notifications.defaults"
CHANNELS = ("email", "telegram", "webhook")
MAX_PENDING_PER_CHANNEL = 100
MAX_PENDING_PANEL_PER_CHANNEL = 20
COOLDOWN = timedelta(minutes=5)
Channel = Literal["email", "telegram", "webhook"]


class EventKind(StrEnum):
    DISK_QUOTA = "disk_quota"
    INODE_QUOTA = "inode_quota"
    BACKUP_FAILED = "backup_failed"
    SSL_EXPIRING = "ssl_expiring"
    SSL_RENEWAL_FAILED = "ssl_renewal_failed"
    GUARD_FINDING = "guard_finding"
    GUARD_QUARANTINE = "guard_quarantine"
    SITE_DOWN = "site_down"
    SITE_RECOVERED = "site_recovered"
    SERVICE_DOWN = "service_down"
    UPDATE_AVAILABLE = "update_available"
    LOGIN_NEW_IP = "login_new_ip"


ADMIN_ONLY = frozenset((EventKind.SERVICE_DOWN, EventKind.UPDATE_AVAILABLE))
EVENT_LABELS = {
    EventKind.DISK_QUOTA: "Disk quota nearly full",
    EventKind.INODE_QUOTA: "Inode quota nearly full",
    EventKind.BACKUP_FAILED: "Backup failed",
    EventKind.SSL_EXPIRING: "Certificate expiring",
    EventKind.SSL_RENEWAL_FAILED: "Certificate renewal failed",
    EventKind.GUARD_FINDING: "Guard found suspicious files",
    EventKind.GUARD_QUARANTINE: "Guard quarantined a file",
    EventKind.SITE_DOWN: "Website down",
    EventKind.SITE_RECOVERED: "Website recovered",
    EventKind.SERVICE_DOWN: "Service down",
    EventKind.UPDATE_AVAILABLE: "Panel update available",
    EventKind.LOGIN_NEW_IP: "Sign-in from a new IP",
}


def queue_kinds(panel_event: bool) -> ColumnElement[bool]:
    return (
        NotificationDelivery.kind.in_(ADMIN_ONLY)
        if panel_event
        else NotificationDelivery.kind.not_in(ADMIN_ONLY)
    )


class Defaults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: bool = True
    events: dict[EventKind, bool] = Field(default_factory=dict)

    def enabled(self, kind: EventKind) -> bool:
        return self.events.get(kind, kind != EventKind.LOGIN_NEW_IP)


class TelegramInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: SecretStr = Field(min_length=22, max_length=128)
    chat_id: str = Field(pattern=r"^-?[1-9][0-9]{0,18}$")

    @field_validator("token")
    @classmethod
    def validate_token(cls, value: SecretStr) -> SecretStr:
        if not re.fullmatch(
            r"[0-9]{1,20}:[A-Za-z0-9_-]{20,100}", value.get_secret_value()
        ):
            raise ValueError("Enter a Telegram bot token.")
        return value


class WebhookInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: SecretStr = Field(min_length=1, max_length=2048)
    secret: SecretStr = Field(min_length=16, max_length=256)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: SecretStr) -> SecretStr:
        webhook_endpoint(value.get_secret_value())
        return value


class PreferencesEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: bool | None
    events: dict[EventKind, bool]
    telegram: TelegramInput | None = None
    webhook: WebhookInput | None = None


class EventPreference(BaseModel):
    kind: EventKind
    label: str
    default: bool
    override: bool | None


class PreferencesView(BaseModel):
    email: bool | None
    email_default: bool
    email_address: str | None
    telegram_configured: bool
    webhook_configured: bool
    events: list[EventPreference]


class DeliveryView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str = Field(coerce_numbers_to_str=True)
    channel: Channel
    kind: EventKind
    message: str
    status: Literal["queued", "sending", "sent", "failed", "cancelled"]
    attempts: int
    created_at: datetime
    finished_at: datetime | None
    retry_at: datetime | None
    last_error: str | None


class DeliveryPage(BaseModel):
    items: list[DeliveryView]
    next_before: str | None


BeforeDelivery = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]


def now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def defaults(db: Session) -> Defaults:
    setting = db.get(Setting, DEFAULTS)
    return Defaults.model_validate(setting.value) if setting is not None else Defaults()


def save_defaults(db: Session, value: Defaults, user_id: int, ip: str) -> Defaults:
    db.merge(Setting(key=DEFAULTS, value=value.model_dump(mode="json")))
    audit(db, "notifications.defaults", DEFAULTS, user_id=user_id, ip=ip)
    return value


def email_address(user: User, admin_email: str) -> str | None:
    if user.role == "admin":
        return user.email or admin_email or None
    return user.email if user.email_verified_at is not None else None


def preference_view(db: Session, user: User, admin_email: str) -> PreferencesView:
    saved = db.get(NotificationPreference, user.id)
    default = defaults(db)
    return PreferencesView(
        email=saved.email if saved is not None else None,
        email_default=default.email,
        email_address=email_address(user, admin_email),
        telegram_configured=bool(saved and saved.telegram),
        webhook_configured=bool(saved and saved.webhook),
        events=[
            EventPreference(
                kind=kind,
                label=label,
                default=default.enabled(kind),
                override=saved.events.get(kind) if saved is not None else None,
            )
            for kind, label in EVENT_LABELS.items()
            if user.role == "admin" or kind not in ADMIN_ONLY
        ],
    )


def credential_purpose(user_id: int, channel: str) -> bytes:
    return f"lpanel.notification.{user_id}.{channel}".encode()


class ChannelBusy(Exception):
    pass


@contextmanager
def channel_lock(
    database_path: Path, user_id: int, channel: str, *, dispatch: bool = False
) -> Iterator[None]:
    database_path = database_path.resolve()
    path = database_path.with_name(
        f"{database_path.name}.notification-{user_id}-{channel}.lock"
    )
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            mode = fcntl.LOCK_SH if dispatch else fcntl.LOCK_EX
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ChannelBusy from None
        # Keep the inode in place so API processes share the lock.
        yield
    finally:
        os.close(fd)


def _cancel_channel(db: Session, user_id: int, channel: Channel) -> None:
    reason = "The channel credentials changed."
    db.execute(
        update(NotificationDelivery)
        .where(
            NotificationDelivery.user_id == user_id,
            NotificationDelivery.channel == channel,
            NotificationDelivery.finished_at.is_(None),
        )
        .values(
            status="cancelled",
            due_at=None,
            finished_at=now(),
            last_error=case(
                (
                    and_(
                        NotificationDelivery.status == "queued",
                        NotificationDelivery.attempts > 0,
                        NotificationDelivery.last_error.is_not(None),
                    ),
                    reason + " " + NotificationDelivery.last_error,
                ),
                else_=reason,
            ),
        )
    )


def save_preferences(
    db: Session, user: User, value: PreferencesEdit, key: str, ip: str
) -> None:
    if user.role != "admin" and ADMIN_ONLY.intersection(value.events):
        raise ValueError("These notification events require administrator access.")
    saved = db.get(NotificationPreference, user.id)
    if saved is None:
        saved = NotificationPreference(user_id=user.id)
        db.add(saved)
    saved.email = value.email
    saved.events = {kind.value: enabled for kind, enabled in value.events.items()}
    if "telegram" in value.model_fields_set:
        telegram = value.telegram
        if saved.telegram is not None:
            _cancel_channel(db, user.id, "telegram")
        saved.telegram = (
            cipher(key, credential_purpose(user.id, "telegram"))
            .encrypt(
                TelegramCredential(
                    token=telegram.token.get_secret_value(), chat_id=telegram.chat_id
                )
                .model_dump_json()
                .encode()
            )
            .decode("ascii")
            if telegram is not None
            else None
        )
    if "webhook" in value.model_fields_set:
        webhook = value.webhook
        if saved.webhook is not None:
            _cancel_channel(db, user.id, "webhook")
        saved.webhook = (
            cipher(key, credential_purpose(user.id, "webhook"))
            .encrypt(
                WebhookCredential(
                    url=webhook.url.get_secret_value(),
                    secret=webhook.secret.get_secret_value(),
                )
                .model_dump_json()
                .encode()
            )
            .decode("ascii")
            if webhook is not None
            else None
        )
    audit(db, "notifications.preferences", f"user:{user.id}", user_id=user.id, ip=ip)


class TelegramCredential(BaseModel):
    token: str
    chat_id: str


class WebhookCredential(BaseModel):
    url: str
    secret: str


def enabled(
    saved: NotificationPreference | None, default: Defaults, kind: EventKind
) -> bool:
    return (
        saved.events.get(kind, default.enabled(kind))
        if saved
        else default.enabled(kind)
    )


def channels(
    saved: NotificationPreference | None, default: Defaults
) -> dict[str, bool]:
    return {
        "email": default.email if saved is None or saved.email is None else saved.email,
        "telegram": bool(saved and saved.telegram),
        "webhook": bool(saved and saved.webhook),
    }


def publish(
    db: Session,
    kind: EventKind,
    subject: str,
    event_key: str,
    message: str,
    *,
    account: Account | None = None,
    user: User | None = None,
) -> None:
    """Add deliveries within the same write transaction as the source event."""
    active = select(User).where(User.status == "active")
    admins = User.role == "admin"
    if user is not None:
        recipients = active.where(User.id == user.id)
    elif account is not None:
        if account.deletion_pending:
            return
        recipients = active.where(or_(admins, User.id == account.owner_user_id))
    else:
        recipients = active.where(admins)

    default = defaults(db)
    current = now()
    panel_event = kind in ADMIN_ONLY
    limit = MAX_PENDING_PANEL_PER_CHANNEL if panel_event else MAX_PENDING_PER_CHANNEL
    for recipient in db.scalars(recipients):
        if panel_event and recipient.role != "admin":
            continue
        if recipient.role not in ("admin", "client"):
            continue
        saved = db.get(NotificationPreference, recipient.id)
        if not enabled(saved, default, kind):
            continue
        for channel, configured in channels(saved, default).items():
            if not configured or (
                channel == "email"
                and recipient.role != "admin"
                and not email_address(recipient, "")
            ):
                continue
            deliveries = select(NotificationDelivery.id).where(
                NotificationDelivery.user_id == recipient.id,
                NotificationDelivery.channel == channel,
            )
            same_event = NotificationDelivery.event_key == event_key
            cooldown = current - COOLDOWN
            if kind == EventKind.UPDATE_AVAILABLE:
                same_event = and_(
                    same_event,
                    or_(
                        NotificationDelivery.status == "sent",
                        NotificationDelivery.finished_at.is_(None),
                        NotificationDelivery.finished_at >= cooldown,
                    ),
                )
            if (
                db.scalar(
                    deliveries.where(
                        NotificationDelivery.kind == kind,
                        NotificationDelivery.subject == subject,
                        or_(same_event, NotificationDelivery.created_at >= cooldown),
                    ).limit(1)
                )
                is not None
            ):
                continue
            # Give panel alerts their own capacity even when tenant events
            # have filled the administrator's delivery queue.
            queue = deliveries.where(queue_kinds(panel_event))
            full = (
                db.scalar(
                    queue.where(NotificationDelivery.due_at.is_not(None))
                    .offset(limit - 1)
                    .limit(1)
                )
                is not None
            )
            # Reserve a bounded waiting queue. The worker promotes its oldest
            # row when a delivery frees a slot in this recipient's channel.
            waiting_full = (
                full
                and db.scalar(
                    queue.where(
                        NotificationDelivery.status == "queued",
                        NotificationDelivery.due_at.is_(None),
                    )
                    .offset(limit - 1)
                    .limit(1)
                )
                is not None
            )
            db.add(
                NotificationDelivery(
                    user_id=recipient.id,
                    role=recipient.role,
                    account_id=account.id if account is not None else None,
                    channel=channel,
                    kind=kind,
                    subject=subject,
                    event_key=event_key,
                    message=message[:1200],
                    status="failed" if waiting_full else "queued",
                    attempts=0,
                    created_at=current,
                    due_at=None if full else current,
                    finished_at=current if waiting_full else None,
                    last_error=(
                        "Delivery queue is full."
                        if waiting_full
                        else "Waiting for a delivery queue slot."
                        if full
                        else None
                    ),
                )
            )


def delivery_page(db: Session, user: User, before: str | None) -> DeliveryPage:
    query = select(NotificationDelivery).where(
        NotificationDelivery.user_id == user.id,
        NotificationDelivery.role == user.role,
    )
    if user.role != "admin":
        owned = select(Account.id).where(Account.owner_user_id == user.id)
        query = query.where(
            or_(
                NotificationDelivery.account_id.is_(None),
                NotificationDelivery.account_id.in_(owned),
            )
        )
    if before is not None:
        query = query.where(NotificationDelivery.id < min(int(before), 2**63 - 1))
    rows = list(db.scalars(query.order_by(NotificationDelivery.id.desc()).limit(51)))
    return DeliveryPage(
        items=[
            DeliveryView.model_validate(
                {
                    "id": row.id,
                    "channel": row.channel,
                    "kind": row.kind,
                    "message": row.message,
                    "status": row.status,
                    "attempts": row.attempts,
                    "created_at": row.created_at.replace(tzinfo=UTC),
                    "finished_at": row.finished_at.replace(tzinfo=UTC)
                    if row.finished_at
                    else None,
                    "retry_at": row.due_at.replace(tzinfo=UTC)
                    if row.status == "queued" and row.due_at
                    else None,
                    "last_error": row.last_error,
                }
            )
            for row in rows[:50]
        ],
        next_before=str(rows[49].id) if len(rows) > 50 else None,
    )
