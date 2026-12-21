from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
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
from lpanel.db import write_transaction
from lpanel.models import Plan, Setting
from lpanel.services import locales, webmail
from lpanel.services.audit import audit
from lpanel.services.mailer import MailError, mailbox_address
from lpanel.services.plans import Slug


def plain_text(value: str) -> str:
    if any(not char.isprintable() and char != "\n" for char in value):
        raise ValueError("Use printable text.")
    return value


PlainText = Annotated[str, AfterValidator(plain_text)]
BrandColor = Annotated[str, StringConstraints(pattern=r"^#[0-9a-fA-F]{6}$")]
DEFAULT_BRAND_COLOR = "#c63131"
LandingIcon = Literal["shield", "code", "apps", "database", "lock", "layout"]


class LandingFeature(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    title: PlainText = Field(min_length=1, max_length=80)
    text: PlainText = Field(min_length=1, max_length=320)
    icon: LandingIcon


class LandingFaq(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    question: PlainText = Field(min_length=1, max_length=160)
    answer: PlainText = Field(min_length=1, max_length=800)


DEFAULT_HEADLINE = "A better home for your website"
DEFAULT_SUBHEADLINE = (
    "Get your website online with web hosting that puts you in control. "
    "Set up your site, secure it with SSL, and manage it all from one panel."
)
DEFAULT_FEATURES = (
    LandingFeature(
        icon="shield",
        title="Free SSL certificates",
        text="Secure your site with a free Let’s Encrypt certificate and serve it over HTTPS.",
    ),
    LandingFeature(
        icon="code",
        title="Choose your PHP version",
        text="Select from the PHP versions available on your server to suit each site.",
    ),
    LandingFeature(
        icon="apps",
        title="One-click app installs",
        text="Set up WordPress, Laravel, or Joomla from your hosting panel.",
    ),
    LandingFeature(
        icon="database",
        title="Databases with phpMyAdmin",
        text="Open phpMyAdmin from your panel to manage your site’s databases.",
    ),
    LandingFeature(
        icon="lock",
        title="An isolated hosting account",
        text="Your sites run under a dedicated hosting account, separate from other customers.",
    ),
    LandingFeature(
        icon="layout",
        title="A modern control panel",
        text="Manage your sites, databases, PHP settings, and SSL certificates in one place.",
    ),
)
DEFAULT_FAQ = (
    LandingFaq(
        question="How do I choose a hosting plan?",
        answer="Compare the site, database, storage, and bandwidth limits. Choose a plan with room for the sites you want to host.",
    ),
    LandingFaq(
        question="Can I upgrade my plan later?",
        answer="If an eligible upgrade is available, you can request it from your client panel. Your hosting provider reviews the request.",
    ),
    LandingFaq(
        question="Is SSL included?",
        answer="Yes. You can request a free Let’s Encrypt SSL certificate from your panel once your domain points to your hosting server.",
    ),
    LandingFaq(
        question="Which apps can I install?",
        answer="The quick app installer can set up WordPress, Laravel, and Joomla. You can also host your own PHP site.",
    ),
)


class SiteSettingsInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    brand_name: (
        Annotated[
            str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)
        ]
        | SkipJsonSchema[None]
    ) = None
    logo_url: HttpUrl | None = None
    brand_color: BrandColor | SkipJsonSchema[None] = None
    signups_open: bool | SkipJsonSchema[None] = None
    default_locale: locales.Locale | SkipJsonSchema[None] = None
    promo_text: PlainText | None = Field(default=None, max_length=160)
    hero_headline: PlainText | None = Field(default=None, max_length=100)
    hero_subheadline: PlainText | None = Field(default=None, max_length=320)
    featured_plan_slug: Slug | None = None
    features: list[LandingFeature] | None = Field(default=None, max_length=12)
    faq: list[LandingFaq] | None = Field(default=None, max_length=12)
    contact_email: str | None = Field(default=None, max_length=254)
    terms_url: HttpUrl | None = None
    privacy_url: HttpUrl | None = None
    revision: int = Field(ge=0)

    @field_validator("promo_text", "hero_headline", "hero_subheadline")
    @classmethod
    def optional_text(cls, value: str | None) -> str | None:
        return (value.strip() or None) if value is not None else None

    @field_validator("contact_email")
    @classmethod
    def validate_contact_email(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        try:
            return mailbox_address(value.strip(), "Contact email").addr_spec
        except MailError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator(
        "brand_name", "brand_color", "signups_open", "default_locale", mode="before"
    )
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

    @field_validator("logo_url", "terms_url", "privacy_url")
    @classmethod
    def require_https_url(cls, url: HttpUrl | None) -> HttpUrl | None:
        if url and (
            url.scheme != "https"
            or url.username is not None
            or url.password is not None
        ):
            raise ValueError("Use an HTTPS URL without credentials.")
        return url


class SiteSettingsView(BaseModel):
    brand_name: str
    logo_url: str | None
    signups_open: bool
    default_locale: locales.Locale = locales.DEFAULT_LOCALE
    promo_text: str | None
    hero_headline: str
    hero_subheadline: str
    featured_plan_slug: str | None
    features: list[LandingFeature]
    faq: list[LandingFaq]
    contact_email: str | None
    terms_url: str | None
    privacy_url: str | None


class AdminSiteSettingsView(SiteSettingsView):
    brand_color: BrandColor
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


def brand_color(db: Session) -> str:
    setting = db.get(Setting, "brand_color")
    return (
        setting.value
        if setting is not None and isinstance(setting.value, str)
        else DEFAULT_BRAND_COLOR
    )


def read_public_settings(db: Session, config: Settings) -> SiteSettingsView:
    query = select(Setting.key, Setting.value).where(
        Setting.key.in_(SiteSettingsView.model_fields)
    )
    values = dict(db.execute(query).tuples().all())
    return SiteSettingsView.model_validate(
        {
            **dict.fromkeys(SiteSettingsView.model_fields),
            **values,
            "brand_name": brand
            if isinstance(brand := values.get("brand_name"), str) and brand
            else config.brand_name,
            "logo_url": logo
            if isinstance(logo := values.get("logo_url"), str)
            else None,
            "signups_open": values.get("signups_open") is True,
            "default_locale": locales.supported_locale(values.get("default_locale")),
            "hero_headline": values.get("hero_headline") or DEFAULT_HEADLINE,
            "hero_subheadline": values.get("hero_subheadline") or DEFAULT_SUBHEADLINE,
            "features": DEFAULT_FEATURES
            if values.get("features") is None
            else values["features"],
            "faq": DEFAULT_FAQ if values.get("faq") is None else values["faq"],
        }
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
        brand_color=brand_color(db),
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
            details={
                key: values[key]
                for key in ("signups_open", "default_locale")
                if key in values
            },
        )
        if (
            config.mail_hosting
            and {"brand_name", "logo_url", "brand_color"} & values.keys()
        ):
            webmail.refresh_branding(db, user_id, ip)
        db.flush()
        return read_site_settings(db, config)
