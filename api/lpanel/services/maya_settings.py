"""Persist mode-scoped Maya credentials using the panel's secret encryption."""

import re
from typing import Literal

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import CheckoutAttempt, MayaSettings
from lpanel.services import maya
from lpanel.services.audit import audit
from lpanel.services.backup_targets import cipher

type Mode = Literal["sandbox", "live"]


class MayaInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    enabled: bool
    mode: Mode
    public_key: SecretStr | None = None
    secret_key: SecretStr | None = None


class MayaView(BaseModel):
    enabled: bool
    mode: Mode
    public_key_last4: str | None
    secret_key_last4: str | None
    webhook_url: str | None
    billing_mode_matches: bool


def active(db: Session) -> MayaSettings | None:
    return db.scalar(select(MayaSettings).where(MayaSettings.selected.is_(True)))


def configured(db: Session, settings: Settings) -> bool:
    row = db.get(MayaSettings, settings.stripe_test_mode)
    return bool(
        settings.panel_domain
        and row
        and row.selected
        and row.enabled
        and row.public_key
        and row.secret_key_ciphertext
    )


def webhook_url(settings: Settings) -> str | None:
    return (
        f"https://{settings.panel_domain}{maya.WEBHOOK_PATH}"
        if settings.panel_domain
        else None
    )


def view(db: Session, settings: Settings) -> MayaView:
    row = active(db)
    mode = row.test_mode if row else settings.stripe_test_mode
    return MayaView(
        enabled=bool(row and row.enabled),
        mode="sandbox" if mode else "live",
        public_key_last4=row.public_key[-4:] if row and row.public_key else None,
        secret_key_last4=row.secret_key_last4 if row else None,
        webhook_url=webhook_url(settings),
        billing_mode_matches=mode == settings.stripe_test_mode,
    )


def _cipher(settings: Settings, test_mode: bool) -> Fernet:
    secret = settings.secret_key.get_secret_value()
    if not secret:
        raise maya.Unavailable("Configure the panel secret key before using Maya.")
    return cipher(secret, b"lpanel-maya-sandbox" if test_mode else b"lpanel-maya-live")


def gateway(settings: Settings, row: MayaSettings) -> maya.Maya:
    if not row.secret_key_ciphertext:
        raise maya.Unavailable("Maya credentials are unavailable for this environment.")
    try:
        secret = (
            _cipher(settings, row.test_mode)
            .decrypt(row.secret_key_ciphertext.encode())
            .decode()
        )
    except InvalidToken:
        raise maya.Unavailable(
            "The panel could not decrypt the Maya secret key."
        ) from None
    return maya.Maya(row.test_mode, secret=secret, public=row.public_key or "")


def _submitted(value: SecretStr | None, prefix: str) -> str | None:
    if value is None:
        return None
    key = value.get_secret_value().strip()
    if not re.fullmatch(rf"{prefix}-[a-zA-Z0-9_-]{{8,125}}", key):
        raise maya.InvalidKeys(
            f"Enter a valid Maya {'public' if prefix == 'pk' else 'secret'} key."
        )
    return key


def save(
    db: Session, settings: Settings, data: MayaInput, actor: int, ip: str
) -> MayaView:
    test_mode = data.mode == "sandbox"
    submitted_public = _submitted(data.public_key, "pk")
    submitted_secret = _submitted(data.secret_key, "sk")
    with db.begin():
        current = db.get(MayaSettings, test_mode)
        public = submitted_public or (current.public_key if current else None)
        secret = submitted_secret
        if (
            secret is None
            and current
            and current.secret_key_ciphertext
            and (data.enabled or submitted_public)
        ):
            secret = gateway(settings, current).secret
    if data.enabled or submitted_public or submitted_secret:
        if not public or not secret:
            raise maya.InvalidKeys(
                "Enter both Maya API keys for the selected environment."
            )
        maya.Maya(test_mode, secret=secret, public=public).validate_keys()
    encrypted = (
        _cipher(settings, test_mode).encrypt(submitted_secret.encode()).decode()
        if submitted_secret
        else None
    )
    with write_transaction(db):
        current = db.get(MayaSettings, test_mode)
        if current is None:
            current = MayaSettings(test_mode=test_mode, selected=False, enabled=False)
            db.add(current)
        if (submitted_public or submitted_secret) and db.scalar(
            select(CheckoutAttempt.token)
            .where(
                CheckoutAttempt.provider == "maya",
                CheckoutAttempt.test_mode == test_mode,
                CheckoutAttempt.outcome.is_(None),
            )
            .limit(1)
        ):
            raise maya.InvalidKeys(
                "Wait for open Maya checkouts in this environment to settle before replacing keys."
            )
        previous = active(db)
        if previous is not None and previous is not current:
            previous.selected = False
            db.flush()
        current.selected = True
        current.enabled = data.enabled
        if submitted_public:
            current.public_key = submitted_public
        if encrypted and submitted_secret:
            current.secret_key_ciphertext = encrypted
            current.secret_key_last4 = submitted_secret[-4:]
        audit(
            db,
            "billing.maya_settings_updated",
            "billing:maya",
            user_id=actor,
            ip=ip,
            details={
                "mode": data.mode,
                "enabled": data.enabled,
                "keys_updated": bool(submitted_public or submitted_secret),
            },
        )
        return view(db, settings)


def register(db: Session, settings: Settings, actor: int, ip: str) -> None:
    callback = webhook_url(settings)
    with write_transaction(db):
        row = active(db)
        if not callback or row is None or not row.secret_key_ciphertext:
            raise maya.InvalidKeys(
                "Save Maya credentials and configure the client panel domain first."
            )
        client = gateway(settings, row)
        details: dict[str, object] = {
            "mode": "sandbox" if row.test_mode else "live",
            "callback_url": callback,
        }
        audit(
            db,
            "billing.maya_webhook_registration_requested",
            "billing:maya",
            user_id=actor,
            ip=ip,
            details=details,
        )
    created = updated = 0
    try:
        rows = client.webhooks()
        for event in maya.EVENTS:
            matching = [item for item in rows if item.get("name") == event]
            if any(item.get("callbackUrl") == callback for item in matching):
                continue
            if len(matching) > 1:
                raise maya.Unavailable(
                    "Multiple Maya webhooks match an event. Review them in Maya Manager."
                )
            if matching:
                identifier = maya.provider_id(matching[0].get("id"))
                client.request(
                    "PUT", f"{maya.WEBHOOKS}/{identifier}", {"callbackUrl": callback}
                )
                updated += 1
            else:
                client.request(
                    "POST", maya.WEBHOOKS, {"name": event, "callbackUrl": callback}
                )
                created += 1
    except (maya.Unavailable, maya.InvalidEvent):
        with write_transaction(db):
            audit(
                db,
                "billing.maya_webhook_registration_failed",
                "billing:maya",
                user_id=actor,
                ip=ip,
                details={**details, "created": created, "updated": updated},
            )
        raise
    with write_transaction(db):
        audit(
            db,
            "billing.maya_webhooks_registered",
            "billing:maya",
            user_id=actor,
            ip=ip,
            details={**details, "created": created, "updated": updated},
        )
