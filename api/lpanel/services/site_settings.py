from typing import Annotated

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    JsonValue,
    StringConstraints,
    field_validator,
)
from pydantic.json_schema import SkipJsonSchema
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.config import DEFAULT_BRAND_NAME, Settings
from lpanel.models import Plan, Setting
from lpanel.services.audit import audit
from lpanel.services.auth import write_transaction
from lpanel.services.mailer import MailError, mailbox_address


class SiteSettingsInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    brand_name: (
        Annotated[
            str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)
        ]
        | SkipJsonSchema[None]
    ) = None
    logo_url: HttpUrl | None = None
    signups_open: bool | SkipJsonSchema[None] = None
    revision: int = Field(ge=0)

    @field_validator("brand_name", "signups_open", mode="before")
    @classmethod
    def require_value(cls, value: object) -> object:
        if value is None:
            raise ValueError("Omit the field to keep its current value.")
        return value

    @field_validator("brand_name")
    @classmethod
    def require_printable_brand(cls, name: str) -> str:
        if not name.isprintable():
            raise ValueError("Use printable characters for the brand name.")
        return name

    @field_validator("logo_url")
    @classmethod
    def require_https_logo(cls, url: HttpUrl | None) -> HttpUrl | None:
        if url and (
            url.scheme != "https"
            or url.username is not None
            or url.password is not None
        ):
            raise ValueError("Use an HTTPS logo URL without credentials.")
        return url


class SiteSettingsView(BaseModel):
    brand_name: str
    logo_url: str | None
    signups_open: bool


class AdminSiteSettingsView(SiteSettingsView):
    revision: int
    branding_configured: bool
    has_public_plan: bool
    smtp_sender: str | None


class SiteSettingsConflict(Exception):
    pass


def settings_revision(db: Session) -> int:
    setting = db.get(Setting, "site_settings_revision")
    if setting is None:
        return 0
    value = setting.value
    if type(value) is not int or value < 0:
        raise ValueError("Invalid site settings revision.")
    return value


def signups_open(db: Session) -> bool:
    setting = db.get(Setting, "signups_open", populate_existing=True)
    return setting is not None and setting.value is True


def read_public_settings(db: Session, config: Settings) -> SiteSettingsView:
    query = select(Setting.key, Setting.value).where(
        Setting.key.in_(("brand_name", "logo_url", "signups_open"))
    )
    values = dict(db.execute(query).tuples().all())
    brand = values.get("brand_name")
    logo = values.get("logo_url")
    return SiteSettingsView(
        brand_name=brand if isinstance(brand, str) and brand else config.brand_name,
        logo_url=logo if isinstance(logo, str) else None,
        signups_open=values.get("signups_open") is True,
    )


def read_site_settings(db: Session, config: Settings) -> AdminSiteSettingsView:
    site = read_public_settings(db, config)
    smtp_sender = None
    try:
        smtp_sender = mailbox_address(config.smtp_from, "LPANEL_SMTP_FROM").addr_spec
    except MailError:
        pass
    return AdminSiteSettingsView(
        **site.model_dump(),
        revision=settings_revision(db),
        branding_configured=site.brand_name.strip() not in {"", DEFAULT_BRAND_NAME}
        or site.logo_url is not None,
        has_public_plan=db.scalar(
            select(Plan.id).where(Plan.is_public.is_(True)).limit(1)
        )
        is not None,
        smtp_sender=smtp_sender,
    )


def save_site_settings(
    db: Session, data: SiteSettingsInput, config: Settings, user_id: int, ip: str
) -> AdminSiteSettingsView:
    with write_transaction(db):
        revision = settings_revision(db)
        if data.revision != revision:
            raise SiteSettingsConflict
        values: dict[str, JsonValue] = data.model_dump(
            mode="json", exclude_unset=True, exclude={"revision"}
        )
        if not values:
            return read_site_settings(db, config)
        values["site_settings_revision"] = revision + 1
        for key, value in values.items():
            setting = db.get(Setting, key)
            if setting is None:
                db.add(Setting(key=key, value=value))
            else:
                setting.value = value
        audit(
            db,
            "settings.update",
            "settings:site",
            user_id=user_id,
            ip=ip,
            details={"signups_open": data.signups_open}
            if data.signups_open is not None
            else {},
        )
        db.flush()
        return read_site_settings(db, config)
