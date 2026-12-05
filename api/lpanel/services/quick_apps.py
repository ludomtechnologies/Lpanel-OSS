import re
from typing import Annotated, Literal
from urllib.parse import urlunsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, Setting, Site
from lpanel.services import client_budgets
from lpanel.services.audit import audit

QuickApp = Literal["wordpress", "joomla", "laravel"]
APPS: tuple[QuickApp, ...] = ("wordpress", "joomla", "laravel")
AppPath = Annotated[
    str,
    Field(
        max_length=201,
        pattern=r"^/(?:[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}(?:/[a-zA-Z0-9][a-zA-Z0-9_-]{0,63})*)?$",
    ),
]
WordPressInstallationId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
WordPressSlug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]
# Numeric release constraints supported by the managed installer. Composer
# treats OR, AND, hyphen ranges, wildcards and comparisons separately.
_COMPOSER_VERSION = r"[0-9]{1,5}(?:\.[0-9]+){0,3}"
_COMPOSER_ATOM = re.compile(
    rf"{_COMPOSER_VERSION} +- +{_COMPOSER_VERSION}"
    rf"|[~^]{_COMPOSER_VERSION}"
    r"|(?:[0-9]+\.){0,3}[xX*](?:\.[xX*])*"
    rf"|(?:(?:<>|!=|>=?|<=?|==?) *)?{_COMPOSER_VERSION}"
)
_COMPOSER_AND = re.compile(r" *, *| +")


class AppTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: AppPath


class WordPressTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    installation_id: WordPressInstallationId


class InstalledApp(AppTarget):
    app: QuickApp
    version: str | None
    installation_id: WordPressInstallationId | None = None
    discovered: bool = False
    staging_for: str | None = None


class AppLogin(BaseModel):
    url: str
    note: str | None = None


class AppUpdateJob(BaseModel):
    id: str


class _AgentLogin(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    app: QuickApp
    https: bool
    token: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")] | None = None
    login_path: Literal["/login", "/"] | None = None
    path: AppPath | None = None


class WordPressSet(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    slug: WordPressSlug
    plugins: list[WordPressSlug] = Field(default_factory=list, max_length=5)
    theme: WordPressSlug | None = None

    @model_validator(mode="after")
    def check_extensions(self) -> "WordPressSet":
        if len(set(self.plugins)) != len(self.plugins) or not (
            self.plugins or self.theme
        ):
            raise ValueError("Select at least one extension and list each plugin once.")
        return self


class AppSettingsInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool
    default_version: Annotated[str, Field(min_length=1, max_length=128)] | None
    wordpress_sets: list[WordPressSet] = Field(default_factory=list, max_length=20)


class AppSettings(AppSettingsInput):
    app: QuickApp


class InvalidVersion(ValueError):
    pass


def _settings_key(app: QuickApp) -> str:
    return f"quick_app.{app}"


def _app_settings(app: QuickApp, value: object) -> AppSettings:
    data = (
        AppSettingsInput(enabled=True, default_version=None)
        if value is None
        else AppSettingsInput.model_validate(value)
    )
    return AppSettings(app=app, **data.model_dump())


def read_settings(db: Session) -> list[AppSettings]:
    rows = dict(
        db.execute(
            select(Setting.key, Setting.value).where(
                Setting.key.in_([_settings_key(app) for app in APPS])
            )
        )
        .tuples()
        .all()
    )
    return [_app_settings(app, rows.get(_settings_key(app))) for app in APPS]


def install_enabled(db: Session, app: QuickApp) -> bool:
    value = db.scalar(select(Setting.value).where(Setting.key == _settings_key(app)))
    return _app_settings(app, value).enabled


def wordpress_sets(db: Session) -> list[WordPressSet]:
    setting = db.get(Setting, _settings_key("wordpress"))
    return _app_settings("wordpress", setting.value if setting else None).wordpress_sets


def save_settings(
    db: Session, app: QuickApp, data: AppSettingsInput, user_id: int, ip: str
) -> AppSettings:
    validate_version(app, data.default_version)
    if data.wordpress_sets and app != "wordpress":
        raise InvalidVersion("Extension sets are available only for WordPress.")
    if len({item.slug for item in data.wordpress_sets}) != len(data.wordpress_sets):
        raise InvalidVersion("WordPress set names must be unique.")
    with write_transaction(db):
        key = _settings_key(app)
        setting = db.get(Setting, key)
        if setting is not None and "wordpress_sets" not in data.model_fields_set:
            data = data.model_copy(
                update={
                    "wordpress_sets": _app_settings(app, setting.value).wordpress_sets
                }
            )
        values = data.model_dump(mode="json")
        if setting is None:
            db.add(Setting(key=key, value=values))
        else:
            setting.value = values
        audit(db, "quick_app.settings", app, user_id=user_id, ip=ip, details=values)
    return AppSettings(app=app, **data.model_dump())


def validate_version(app: QuickApp, value: str | None) -> None:
    if value is None:
        return
    if app == "laravel":
        if all(
            _composer_group(group) for group in re.split(r"\|\|?", value.strip(" "))
        ):
            return
    else:
        parts = value.split(".")
        counts = (2, 3) if app == "wordpress" else (3,)
        normalized_length = len(value) + (2 if len(parts) == 2 else 0)
        if (
            normalized_length <= 32
            and len(parts) in counts
            and all(
                part.isascii()
                and part.isdecimal()
                and (len(part) == 1 or part[0] != "0")
                for part in parts
            )
        ):
            return
    raise InvalidVersion(
        "Enter a valid release version or Laravel Composer constraint."
    )


def _composer_group(group: str) -> bool:
    group = group.strip(" ")
    position = 0
    while atom := _COMPOSER_ATOM.match(group, position):
        if atom.end() == len(group):
            return True
        separator = _COMPOSER_AND.match(group, atom.end())
        if separator is None:
            return False
        position = separator.end()
    return False


def owned_site(db: Session, site_id: int, user_id: int) -> tuple[Site, Account] | None:
    row = db.execute(
        select(Site, Account)
        .join(Account, Account.id == Site.account_id)
        .where(Site.id == site_id, Account.owner_user_id == user_id)
    ).one_or_none()
    return (row[0], row[1]) if row is not None else None


async def list_installed(
    agent: AgentClient, site: Site, account: Account
) -> list[InstalledApp]:
    result = await agent.call(
        "appinstall.list",
        {"site_id": {"user": account.username, "domain": site.domain}},
    )
    try:
        return TypeAdapter(list[InstalledApp]).validate_python(result)
    except ValidationError:
        raise AgentProtocolError("Invalid installed app list.") from None


def authorize_login(
    db: Session,
    site_id: int,
    user_id: int,
    selection: AppTarget | WordPressTarget,
    ip: str,
) -> tuple[Site, Account] | None:
    with write_transaction(db):
        target = owned_site(db, site_id, user_id)
        if target is None or target[1].status != "active":
            return None
        client_budgets.reserve(db, target[1].id, "app_login")
        audit(
            db,
            "appinstall.login",
            str(site_id),
            user_id=user_id,
            ip=ip,
            details=selection.model_dump(),
        )
        return target


async def login(
    agent: AgentClient,
    site: Site,
    account: Account,
    selection: AppTarget | WordPressTarget,
) -> AppLogin:
    result = await agent.call(
        "appinstall.login",
        {
            "site_id": {"user": account.username, "domain": site.domain},
            **selection.model_dump(),
        },
    )
    try:
        grant = _AgentLogin.model_validate(result)
    except ValidationError:
        raise AgentProtocolError("Invalid app login response.") from None

    if not grant.https:
        raise AgentConflictError("Issue SSL first to open app login for this site.")

    if isinstance(selection, WordPressTarget):
        if grant.app != "wordpress" or grant.path is None:
            raise AgentProtocolError("Invalid WordPress login response.")
        path = grant.path
    else:
        path = selection.path
    prefix = path.rstrip("/")
    if grant.app == "wordpress":
        if not isinstance(selection, WordPressTarget):
            raise AgentProtocolError("WordPress requires an installation identifier.")
        if not grant.token:
            raise AgentProtocolError("Invalid WordPress login response.")
        return AppLogin(
            url=urlunsplit(
                (
                    "https",
                    site.domain,
                    f"{prefix}/wp-login.php",
                    "lpanel_login=1",
                    grant.token,
                )
            )
        )

    route = "/administrator/"
    if grant.app == "laravel":
        if grant.login_path != "/login":
            return AppLogin(
                url=urlunsplit(("https", site.domain, prefix + "/", "", "")),
                note="This Laravel app has no /login page.",
            )
        route = grant.login_path
    return AppLogin(url=urlunsplit(("https", site.domain, prefix + route, "", "")))
