from typing import Literal, cast, get_args

from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from lpanel.db import write_transaction
from lpanel.models import User
from lpanel.services.audit import audit

Locale = Literal["en", "en-GB", "fil", "es"]
DEFAULT_LOCALE: Locale = "en"


def supported_locale(value: object) -> Locale:
    if isinstance(value, str) and value in get_args(Locale):
        return cast(Locale, value)
    return DEFAULT_LOCALE


class LocalePreference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    locale: Locale | None


def save_user_locale(
    db: Session, user_id: int, locale: Locale | None, ip: str
) -> User | None:
    with write_transaction(db):
        user = db.get(User, user_id, populate_existing=True)
        if user is None or user.status != "active":
            return None
        if user.locale != locale:
            user.locale = locale
            audit(
                db,
                "auth.locale.update",
                f"user:{user_id}",
                user_id=user_id,
                ip=ip,
                details={"locale": locale},
            )
        return user
