from __future__ import annotations

from collections.abc import Callable
from secrets import token_urlsafe
from time import time
from typing import Annotated, Literal
from uuid import uuid4

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from idna import IDNAError
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    SecretStr,
    StringConstraints,
    field_validator,
    model_validator,
)
from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentNotFoundError, AgentProtocolError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted
from lpanel.models import (
    Account,
    AuditLog,
    Job,
    MailDomainAuthorization,
    MailListMember,
    MailSettings,
    MailTrackingOwnership,
    OutboxEmail,
    Plan,
    Site,
    User,
)
from lpanel.services import auth, client_budgets, jobs, sites
from lpanel.services.audit import audit
from lpanel.site_names import domain_key

APPLY = "mail.apply"
RECONCILE = "mail.reconcile"
_ADMIN_CLEAR = "mail.clear"
_ADMIN_CLEARED = "mail.cleared_by_admin"
MAX_ENTRIES = 20
MAX_LISTS = 5
LIST_DOMAIN = "lpanel-list.invalid"
LocalPart = Annotated[
    str,
    StringConstraints(min_length=1, max_length=64, pattern=r"^[a-z0-9_][a-z0-9_.-]*$"),
]
QuotaMb = Annotated[int, Field(ge=1, le=10_240, strict=True)]
Destination = Annotated[str, StringConstraints(min_length=3, max_length=254)]
DEFAULT_MAIL_QUOTA_MB = 1024
_hash = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, type=Type.ID)


class InvalidMail(ValueError):
    pass


class MailConflict(ValueError):
    pass


class MailSiteNotFound(ValueError):
    pass


class MailboxSpam(BaseModel):
    model_config = ConfigDict(extra="forbid")

    threshold: int = Field(ge=1, le=100, strict=True)
    move_to_junk: bool = Field(strict=True)
    allow: list[Destination] = Field(max_length=5)
    block: list[Destination] = Field(max_length=5)

    @field_validator("allow", "block")
    @classmethod
    def validate_senders(cls, addresses: list[str]) -> list[str]:
        try:
            return [_destination(address, "", set()).lower() for address in addresses]
        except InvalidMail:
            raise ValueError("Enter a full sender email address.") from None

    @model_validator(mode="after")
    def unique_senders(self) -> MailboxSpam:
        senders = self.allow + self.block
        if len(set(senders)) != len(senders):
            raise ValueError("A spam sender can appear only once.")
        return self


class MailFilterMove(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["move"]
    folder: str = Field(
        min_length=1,
        max_length=48,
        pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9 _-]*[A-Za-z0-9_-])?$",
    )


class MailFilterTerminal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["keep", "discard"]


class MailFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    header: Literal["subject", "from", "to"]
    comparison: Literal["contains", "is"]
    value: str = Field(min_length=1, max_length=128)
    action: MailFilterMove | MailFilterTerminal = Field(discriminator="kind")

    @field_validator("value")
    @classmethod
    def validate_match_text(cls, value: str) -> str:
        if (
            not value.strip()
            or len(value.encode("utf-8", errors="surrogatepass")) > 128
            or any(
                ord(char) < 32
                or 127 <= ord(char) <= 159
                or 0xD800 <= ord(char) <= 0xDFFF
                for char in value
            )
        ):
            raise ValueError(
                "Enter up to 128 bytes of text without control characters."
            )
        return value


class MailboxSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    local: LocalPart
    quota_mb: QuotaMb
    vacation: str | None = Field(default=None, max_length=4096)
    spam: MailboxSpam | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    filters: list[MailFilter] = Field(
        default_factory=list, max_length=8, exclude_if=lambda value: not value
    )

    @field_validator("vacation")
    @classmethod
    def validate_vacation(cls, value: str | None) -> str | None:
        if value is None:
            return None
        message = value.replace("\r\n", "\n")
        if (
            not message.strip()
            or len(message.encode("utf-8", errors="surrogatepass")) > 4096
            or any(
                (
                    ord(char) < 32
                    or 127 <= ord(char) <= 159
                    or 0xD800 <= ord(char) <= 0xDFFF
                )
                and char not in "\t\n"
                for char in message
            )
        ):
            raise ValueError("Invalid vacation message.")
        return message


class MailboxEdit(MailboxSettings):
    password: SecretStr | None = Field(default=None, min_length=12, max_length=128)

    @field_validator("spam")
    @classmethod
    def require_trusted_smtp_identity(
        cls, value: MailboxSpam | None
    ) -> MailboxSpam | None:
        if value is not None and value.allow:
            raise ValueError("Sender allow lists are unavailable for incoming mail.")
        return value

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            password = value.get_secret_value()
            if len(password.encode("utf-8", errors="surrogatepass")) > 128 or any(
                ord(char) < 32
                or 127 <= ord(char) <= 159
                or 0xD800 <= ord(char) <= 0xDFFF
                for char in password
            ):
                raise ValueError("Invalid mailbox password.")
        return value


class SavedMailbox(MailboxSettings):
    id: str
    password_hash: str


class Forwarder(BaseModel):
    model_config = ConfigDict(extra="forbid")

    local: LocalPart
    destination: Destination


class MailingList(BaseModel):
    local: LocalPart
    id: str
    generation: int


class PublishedMail(BaseModel):
    mailboxes: list[MailboxSettings] = Field(default_factory=list)
    forwarders: list[Forwarder] = Field(default_factory=list)
    catch_all: str | None = None
    lists: list[MailingList] = Field(default_factory=list)
    split_delivery: str | None = None

    @classmethod
    def from_record(cls, record: MailSettings) -> PublishedMail:
        return cls.model_validate(record.applied_config, extra="ignore")


class MailConfig(BaseModel):
    mailboxes: list[SavedMailbox] = Field(default_factory=list)
    forwarders: list[Forwarder] = Field(default_factory=list)
    catch_all: str | None = None
    lists: list[MailingList] = Field(
        default_factory=list, exclude_if=lambda value: not value
    )
    split_delivery: str | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    def has_entries(self) -> bool:
        return bool(
            self.mailboxes
            or self.forwarders
            or self.catch_all
            or self.lists
            or self.split_delivery
        )

    def published(self) -> PublishedMail:
        return PublishedMail(
            mailboxes=[
                MailboxSettings(
                    local=item.local,
                    quota_mb=item.quota_mb,
                    vacation=item.vacation,
                    spam=item.spam,
                    filters=item.filters,
                )
                for item in self.mailboxes
            ],
            forwarders=self.forwarders,
            catch_all=self.catch_all,
            lists=self.lists,
            split_delivery=self.split_delivery,
        )


class MailEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(ge=0, strict=True)
    mailboxes: list[MailboxEdit] = Field(max_length=MAX_ENTRIES)
    forwarders: list[Forwarder] = Field(max_length=MAX_ENTRIES)
    catch_all: Destination | None
    lists: list[LocalPart] | None = Field(default=None, max_length=MAX_LISTS)


class SplitDeliveryEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(ge=0, strict=True)
    host: str | None = Field(max_length=253)


class MailView(BaseModel):
    site_id: int
    domain: str
    account: str
    account_id: int
    revision: int
    authorized: bool
    can_clear: bool
    state: Literal["applied", "pending", "failed"]
    mailboxes: list[MailboxSettings]
    forwarders: list[Forwarder]
    catch_all: str | None
    lists: list[str]
    published_lists: list[str]
    split_delivery: str | None


def _site(db: Session, site_id: int, owner_user_id: int | None) -> tuple[Site, Account]:
    query = select(Site, Account).join(Account, Account.id == Site.account_id)
    if owner_user_id is not None:
        query = query.where(Account.owner_user_id == owner_user_id)
    row = db.execute(
        query.where(Site.id == site_id).execution_options(populate_existing=True)
    ).first()
    if row is None:
        raise MailSiteNotFound("Mail domain not found.")
    return row[0], row[1]


def tracking_generation(db: Session, site_id: int) -> int:
    return db.execute(
        select(MailTrackingOwnership.generation).where(
            MailTrackingOwnership.site_id == site_id
        )
    ).scalar_one()


def _view(
    site: Site,
    account: Account,
    record: MailSettings | None,
    job_status: str | None,
    authorized: bool,
    *,
    published: bool = False,
) -> MailView:
    state: Literal["applied", "pending", "failed"] = "applied"
    if record is None:
        config = PublishedMail()
    elif published:
        config = PublishedMail.from_record(record)
    else:
        config = MailConfig.model_validate(record.config).published()
    if record is not None and record.revision != record.applied_revision:
        state = "failed" if job_status == "failed" else "pending"
    return MailView(
        site_id=site.id,
        domain=site.domain,
        account=account.username,
        account_id=account.id,
        revision=record.revision if record else 0,
        authorized=authorized,
        can_clear=_blocks_deletion(record),
        state=state,
        mailboxes=config.mailboxes,
        forwarders=config.forwarders,
        catch_all=config.catch_all,
        lists=[item.local for item in config.lists],
        published_lists=[item.local for item in PublishedMail.from_record(record).lists]
        if record
        else [],
        split_delivery=config.split_delivery,
    )


def list_domains(db: Session, owner_user_id: int | None = None) -> list[MailView]:
    query = (
        select(Site, Account, MailSettings, Job, MailDomainAuthorization.site_id)
        .join(Account, Account.id == Site.account_id)
        .outerjoin(MailSettings, MailSettings.site_id == Site.id)
        .outerjoin(Job, Job.id == MailSettings.job_id)
        .outerjoin(MailDomainAuthorization, MailDomainAuthorization.site_id == Site.id)
        .order_by(Site.domain)
    )
    if owner_user_id is not None:
        query = query.where(Account.owner_user_id == owner_user_id)
    return [
        _view(
            site,
            account,
            record,
            job.status if job else None,
            grant is not None,
            published=owner_user_id is None or _unpublished_import(record, job),
        )
        for site, account, record, job, grant in db.execute(query)
    ]


def _destination(address: str, domain: str, mailboxes: set[str]) -> str:
    local, separator, host = address.partition("@")
    if (
        not separator
        or not 1 <= len(local) <= 64
        or not local.isascii()
        or not (local[0].isalnum() or local[0] == "_")
        or local.endswith(".")
        or ".." in local
        or any(not (char.isalnum() or char in "._-+") for char in local)
    ):
        raise InvalidMail("Enter a valid forwarding destination.")
    try:
        host = domain_key(host)
    except (IDNAError, ValueError):
        raise InvalidMail("Enter a valid forwarding destination.") from None
    if "." not in host or len(local) + 1 + len(host) > 254 or host == LIST_DOMAIN:
        raise InvalidMail("Enter a valid forwarding destination.")
    if host == domain:
        local = local.lower()
        if local.partition("+")[0] not in mailboxes:
            raise InvalidMail("A destination on this domain must be a mailbox.")
    return f"{local}@{host}"


def _validate_edit(
    edit: MailEdit, domain: str, list_names: list[str]
) -> tuple[list[Forwarder], str | None]:
    names = (
        [item.local for item in edit.mailboxes]
        + [item.local for item in edit.forwarders]
        + list_names
    )
    if len(set(names)) != len(names):
        raise InvalidMail("Each mail address can appear only once.")
    if any(
        ".." in local or local.endswith(".") or len(local) + len(domain) + 1 > 254
        for local in names
    ):
        raise InvalidMail("Enter a valid mailbox, forwarding or list address.")
    mailboxes = {item.local for item in edit.mailboxes}
    forwarders = [
        Forwarder(
            local=item.local,
            destination=_destination(item.destination, domain, mailboxes),
        )
        for item in edit.forwarders
    ]
    catch_all = (
        _destination(edit.catch_all, domain, mailboxes) if edit.catch_all else None
    )
    return forwarders, catch_all


def _unpublished_import(record: MailSettings | None, job: Job | None) -> bool:
    return (
        record is not None
        and record.revision != record.applied_revision
        and job is not None
        and isinstance(job.params.get("cpanel"), dict)
    )


def _edit_target(
    db: Session,
    site_id: int,
    owner_user_id: int | None,
    revision: int | None,
    *,
    allow_import_clear: bool = False,
) -> tuple[Site, Account, MailSettings | None]:
    site, account = _site(db, site_id, owner_user_id)
    if account.deletion_pending or site.pending_action in {"create", "delete"}:
        raise MailConflict("The site must finish provisioning or deletion first.")
    record = db.get(MailSettings, site.id, populate_existing=True)
    if revision is not None and revision != (record.revision if record else 0):
        raise MailConflict("Mail settings have changed. Refresh and try again.")
    old_job = db.get(Job, record.job_id, populate_existing=True) if record else None
    if old_job is not None and old_job.status in {"queued", "running"}:
        raise MailConflict("Wait for the current mail update to finish.")
    if not allow_import_clear and _unpublished_import(record, old_job):
        raise MailConflict(
            "Resume the mail import or have an administrator clear it first."
        )
    return site, account, record


def _creates_entries(
    config: MailConfig | PublishedMail, applied: PublishedMail
) -> bool:
    return bool(
        {item.local for item in config.mailboxes}
        - {item.local for item in applied.mailboxes}
        or {item.local for item in config.forwarders}
        - {item.local for item in applied.forwarders}
        or (config.catch_all and not applied.catch_all)
        or {item.id for item in config.lists} - {item.id for item in applied.lists}
        or (config.split_delivery and not applied.split_delivery)
    )


def _mail_quota(db: Session, account: Account) -> int:
    plan = db.get(Plan, account.plan_id)
    if plan is not None and plan.mail_quota_mb is not None:
        return plan.mail_quota_mb
    disk = account.provisioned_disk_mb
    return DEFAULT_MAIL_QUOTA_MB if disk is None else min(DEFAULT_MAIL_QUOTA_MB, disk)


def _check_capacity(
    db: Session, site: Site, account: Account, quotas: list[MailboxSettings]
) -> None:
    requested = sum(item.quota_mb for item in quotas)
    if not requested:
        return
    records = db.scalars(
        select(MailSettings)
        .join(Site, Site.id == MailSettings.site_id)
        .where(Site.account_id == account.id)
    )
    reserved = previous = 0
    for record in records:
        applied = sum(
            item.quota_mb for item in PublishedMail.from_record(record).mailboxes
        )
        if record.site_id == site.id:
            previous = applied
        else:
            desired = sum(
                item.quota_mb
                for item in MailConfig.model_validate(record.config).mailboxes
            )
            reserved += max(applied, desired)
    if requested > previous and requested + reserved > _mail_quota(db, account):
        raise InvalidMail("Mailbox quotas exceed this account's mail storage limit.")


def _queue(
    db: Session,
    site: Site,
    account: Account,
    record: MailSettings | None,
    config: MailConfig,
    *,
    authorized: bool,
    actor_id: int | None,
    ip: str | None,
    action: str,
) -> MailView:
    revision = (record.revision if record else 0) + 1
    job = jobs.enqueue(
        db,
        APPLY,
        {"site_id": site.id, "revision": revision},
        account_id=account.id,
        user_id=actor_id,
        ip=ip,
        audit_details={"action": action, "site_id": site.id, "revision": revision},
    )
    if record is None:
        record = MailSettings(site_id=site.id, applied_revision=0, applied_config={})
        db.add(record)
    record.config = config.model_dump(mode="json")
    record.job_id = job.id
    record.revision = revision
    return _view(
        site, account, record, "queued", authorized, published=action == _ADMIN_CLEAR
    )


def authorize(
    db: Session,
    site_id: int,
    revision: int,
    *,
    settings: Settings,
    actor_id: int,
    ip: str,
    require_license: Callable[[], None],
) -> MailView:
    db.rollback()
    with write_transaction(db):
        site, account, record = _edit_target(db, site_id, None, revision)
        _check_mail_domain(site.domain, settings)
        if db.get(MailDomainAuthorization, site_id) is None:
            require_license()
            db.add(MailDomainAuthorization(site_id=site_id))
            audit(db, "mail.authorize", f"site:{site_id}", user_id=actor_id, ip=ip)
        status = (
            db.scalar(select(Job.status).where(Job.id == record.job_id))
            if record
            else None
        )
        return _view(site, account, record, status, True, published=True)


def _check_mail_domain(domain: str, settings: Settings) -> None:
    try:
        sites.check_system_names({domain}, settings)
        if domain == "lpanel-smtp-probe.invalid":
            raise MailConflict("This domain is reserved for SMTP policy verification.")
        if domain_key(domain) == LIST_DOMAIN:
            raise MailConflict("This domain is reserved for mailing list delivery.")
        for address in (settings.smtp_from, settings.admin_email):
            host = address.rpartition("@")[2] if "@" in address else ""
            if host and domain_key(host) == domain:
                raise MailConflict("This domain is reserved for panel email.")
    except (sites.SiteNameReserved, IDNAError, ValueError) as exc:
        raise MailConflict(str(exc)) from None


def _open_import_window(window: JsonValue, now: float) -> bool:
    if not isinstance(window, dict):
        return False
    start, stop = window.get("start"), window.get("stop")
    return (
        "start" in window
        and "stop" in window
        and (start is None or type(start) is int and start <= now)
        and (stop is None or type(stop) is int and now < stop)
    )


def queue_cpanel_import(
    db: Session,
    site_id: int,
    edit: MailEdit,
    hashes: dict[str, str],
    source: dict[str, JsonValue],
    *,
    settings: Settings,
    import_id: int,
    account_id: int,
    actor_id: int,
    ip: str,
    vacation_windows: dict[str, JsonValue] | None = None,
) -> int:
    forwarders, catch_all = _validate_edit(edit, str(source["domain"]), [])
    with auth.password_hash_slot():
        mailboxes = [
            SavedMailbox(
                **item.model_dump(exclude={"password"}),
                id=uuid4().hex,
                password_hash=hashes.get(item.local) or _hash.hash(token_urlsafe(32)),
            )
            for item in edit.mailboxes
        ]
    with write_transaction(db):
        site, account, record = _edit_target(db, site_id, None, edit.revision)
        if account.id != account_id or site.domain != source["domain"]:
            raise MailConflict("Mail domain ownership changed during the import.")
        if record and (
            MailConfig.model_validate(record.config).has_entries()
            or PublishedMail.from_record(record).mailboxes
            or record.revision != record.applied_revision
        ):
            raise MailConflict("The destination already has mail settings.")
        _check_mail_domain(site.domain, settings)
        _check_capacity(db, site, account, list(edit.mailboxes))
        if db.get(MailDomainAuthorization, site_id) is None:
            db.add(MailDomainAuthorization(site_id=site_id))
            audit(db, "mail.authorize", f"site:{site_id}", user_id=actor_id, ip=ip)
        _queue(
            db,
            site,
            account,
            record,
            MailConfig(mailboxes=mailboxes, forwarders=forwarders, catch_all=catch_all),
            authorized=True,
            actor_id=actor_id,
            ip=ip,
            action="cpanel.mail",
        )
        saved = db.get_one(MailSettings, site_id)
        child = db.get_one(Job, saved.job_id)
        child.params = {
            **child.params,
            "cpanel": source,
            "import_id": import_id,
            "cpanel_vacation_windows": vacation_windows or {},
            "reset_mailboxes": [
                item.local for item in mailboxes if item.local not in hashes
            ],
            "owner_user_id": account.owner_user_id,
        }
        return child.id


def clear(
    db: Session,
    site_id: int,
    revision: int | None,
    *,
    actor_id: int | None,
    ip: str | None,
) -> MailView:
    db.rollback()
    with write_transaction(db):
        site, account, record = _edit_target(
            db, site_id, None, revision, allow_import_clear=True
        )
        return _clear_site(db, site, account, record, actor_id=actor_id, ip=ip)


def clear_account(
    db: Session, account_id: int, *, actor_id: int, ip: str
) -> list[MailView]:
    db.rollback()
    with write_transaction(db):
        if db.get(Account, account_id) is None:
            raise MailSiteNotFound("Hosting account not found.")
        targets = db.execute(
            select(Site.id, MailSettings.revision)
            .outerjoin(MailSettings, MailSettings.site_id == Site.id)
            .outerjoin(
                MailDomainAuthorization, MailDomainAuthorization.site_id == Site.id
            )
            .where(
                Site.account_id == account_id,
                (MailSettings.site_id.is_not(None))
                | (MailDomainAuthorization.site_id.is_not(None)),
            )
        ).all()
        results = []
        for site_id, revision in targets:
            site, account, record = _edit_target(
                db, site_id, None, revision or 0, allow_import_clear=True
            )
            if (
                _blocks_deletion(record)
                or db.get(MailDomainAuthorization, site_id) is not None
            ):
                results.append(
                    _clear_site(db, site, account, record, actor_id=actor_id, ip=ip)
                )
        if results:
            audit(
                db,
                "mail.clear_account",
                f"account:{account_id}",
                user_id=actor_id,
                ip=ip,
            )
        return results


def _clear_site(
    db: Session,
    site: Site,
    account: Account,
    record: MailSettings | None,
    *,
    actor_id: int | None,
    ip: str | None,
) -> MailView:
    grant = db.get(MailDomainAuthorization, site.id)
    if grant is not None:
        db.delete(grant)
    if not _blocks_deletion(record):
        if grant is not None:
            audit(db, _ADMIN_CLEARED, f"site:{site.id}", user_id=actor_id, ip=ip)
        return _view(site, account, record, None, False, published=True)
    return _queue(
        db,
        site,
        account,
        record,
        MailConfig(),
        authorized=False,
        actor_id=actor_id,
        ip=ip,
        action=_ADMIN_CLEAR,
    )


def _same_mail(left: MailConfig, right: MailConfig) -> bool:
    return (
        left.catch_all == right.catch_all
        and left.split_delivery == right.split_delivery
        and {item.local: item for item in left.lists}
        == {item.local: item for item in right.lists}
        and {item.local: item for item in left.mailboxes}
        == {item.local: item for item in right.mailboxes}
        and {item.local: item for item in left.forwarders}
        == {item.local: item for item in right.forwarders}
    )


def save_split_delivery(
    db: Session,
    site_id: int,
    edit: SplitDeliveryEdit,
    *,
    settings: Settings,
    actor_id: int,
    ip: str,
    require_license: Callable[[], None],
) -> MailView:
    relay = edit.host
    if relay is not None:
        try:
            relay = domain_key(relay)
        except (IDNAError, ValueError):
            raise InvalidMail("Enter a fully qualified mail server hostname.") from None
        if "." not in relay or relay in {
            settings.mail_host.lower(),
            LIST_DOMAIN,
            "lpanel-smtp-probe.invalid",
        }:
            raise InvalidMail("Enter a different mail server hostname.")

    db.rollback()
    with write_transaction(db):
        site, account, record = _edit_target(db, site_id, None, edit.revision)
        authorized = db.get(MailDomainAuthorization, site_id) is not None
        if not authorized:
            raise MailConflict("Authorize local mail for the domain first.")
        config = MailConfig.model_validate(record.config) if record else MailConfig()
        if relay is not None and (relay == site.domain or config.catch_all):
            raise InvalidMail(
                "Use a different mail server and remove catch-all forwarding first."
            )
        if relay == config.split_delivery and (
            record is None or record.revision == record.applied_revision
        ):
            return _view(site, account, record, None, authorized)
        config.split_delivery = relay
        if _creates_entries(
            config, PublishedMail.from_record(record) if record else PublishedMail()
        ):
            require_license()
        return _queue(
            db,
            site,
            account,
            record,
            config,
            authorized=authorized,
            actor_id=actor_id,
            ip=ip,
            action="mail.split_delivery",
        )


def _same_password(password: str, previous: SavedMailbox | None) -> bool:
    if previous is None:
        return False
    try:
        return _hash.verify(previous.password_hash, password)
    except VerifyMismatchError:
        return False


def save(
    db: Session,
    site_id: int,
    edit: MailEdit,
    *,
    owner_user_id: int,
    ip: str,
    require_license: Callable[[], None],
) -> MailView:
    db.rollback()
    with write_transaction(db):
        site, account, record = _edit_target(db, site_id, owner_user_id, edit.revision)
        current = MailConfig.model_validate(record.config) if record else MailConfig()
        applied = PublishedMail.from_record(record) if record else PublishedMail()
        names = (
            edit.lists
            if edit.lists is not None
            else [item.local for item in current.lists]
        )
        generation = tracking_generation(db, site.id)
        identities = {
            item.local: item
            for item in [*current.lists, *applied.lists]
            if item.generation == generation
        }
        lists = [
            identities.get(local)
            or MailingList(local=local, id=uuid4().hex, generation=generation)
            for local in sorted(names)
        ]
        forwarders, catch_all = _validate_edit(edit, site.domain, names)
        if catch_all and current.split_delivery:
            raise InvalidMail(
                "Split delivery and catch-all forwarding cannot be used together."
            )
        authorized = db.get(MailDomainAuthorization, site_id) is not None
        has_entries = bool(
            edit.mailboxes or forwarders or catch_all or lists or current.split_delivery
        )
        if has_entries and not authorized:
            raise MailConflict(
                "An administrator must authorize mail hosting for this domain."
            )
        _check_capacity(db, site, account, list(edit.mailboxes))
        existing = {item.local: item for item in current.mailboxes}
        applied_mailboxes = record.applied_config.get("mailboxes") if record else None
        if isinstance(applied_mailboxes, list):
            # The applied configuration retains mailbox identities and hashes
            # even when a failed draft removed the mailbox.
            for saved in applied_mailboxes:
                if isinstance(saved, dict) and "id" in saved:
                    published = SavedMailbox.model_validate(saved)
                    existing.setdefault(published.local, published)
        new_mailboxes = {item.local for item in edit.mailboxes} - existing.keys()
        if new_mailboxes & {item.local for item in applied.mailboxes}:
            raise MailConflict(
                "The published mailbox identity is unavailable. Contact an administrator."
            )
        if any(
            item.local in new_mailboxes and item.password is None
            for item in edit.mailboxes
        ):
            raise InvalidMail("Set a password for each new mailbox.")
        if record is None and not has_entries:
            return _view(site, account, None, None, authorized)
        proposed = PublishedMail(
            mailboxes=list(edit.mailboxes),
            forwarders=forwarders,
            catch_all=catch_all,
            lists=lists,
            split_delivery=current.split_delivery,
        )
        if _creates_entries(proposed, applied):
            require_license()
        if any(item.password is not None for item in edit.mailboxes):
            client_budgets.reserve(db, account.id, "mail")

    passwords = {
        item.local: item.password
        for item in edit.mailboxes
        if item.password is not None
    }
    hashes: dict[str, str] = {}
    if passwords:
        with auth.password_hash_slot():
            hashes = {
                local: _hash.hash(password.get_secret_value())
                for local, password in passwords.items()
                if not _same_password(password.get_secret_value(), existing.get(local))
            }
    mailboxes = []
    for item in edit.mailboxes:
        previous = existing.get(item.local)
        mailboxes.append(
            SavedMailbox(
                local=item.local,
                quota_mb=item.quota_mb,
                vacation=item.vacation,
                spam=item.spam
                if "spam" in item.model_fields_set or previous is None
                else previous.spam,
                filters=item.filters
                if "filters" in item.model_fields_set or previous is None
                else previous.filters,
                id=previous.id if previous else uuid4().hex,
                password_hash=hashes[item.local]
                if item.local in hashes
                else existing[item.local].password_hash,
            )
        )
    config = MailConfig(
        mailboxes=mailboxes,
        forwarders=forwarders,
        catch_all=catch_all,
        lists=lists,
        split_delivery=current.split_delivery,
    )

    # Another write may have changed the site or the revision during hashing.
    with write_transaction(db):
        site, account, record = _edit_target(db, site_id, owner_user_id, edit.revision)
        if lists and tracking_generation(db, site.id) != generation:
            raise MailConflict(
                "The mail domain ownership has changed. Refresh and try again."
            )
        authorized = db.get(MailDomainAuthorization, site_id) is not None
        if config.has_entries() and not authorized:
            raise MailConflict(
                "An administrator must authorize mail hosting for this domain."
            )
        if record is not None and (
            record.revision == record.applied_revision
            and _same_mail(config, MailConfig.model_validate(record.config))
        ):
            return _view(site, account, record, None, authorized)
        _check_capacity(db, site, account, list(edit.mailboxes))
        if _creates_entries(config, applied):
            require_license()
        if not passwords:
            client_budgets.reserve(db, account.id, "mail")
        return _queue(
            db,
            site,
            account,
            record,
            config,
            authorized=authorized,
            actor_id=owner_user_id,
            ip=ip,
            action=APPLY,
        )


def blocks_site_deletion(db: Session, site_id: int) -> bool:
    return _blocks_deletion(db.get(MailSettings, site_id))


def _blocks_deletion(record: MailSettings | None) -> bool:
    return record is not None and (
        record.revision != record.applied_revision
        or MailConfig.model_validate(record.config).has_entries()
    )


def _load_job(
    engine: Engine,
    job: Job,
) -> tuple[int, int, dict[str, JsonValue], bool, bool] | None:
    site_id, revision = job.params.get("site_id"), job.params.get("revision")
    if type(site_id) is not int or type(revision) is not int:
        return None
    with Session(engine) as db:
        record = db.get(MailSettings, site_id)
        if record is None or record.revision != revision or record.job_id != job.id:
            return None
        site, account = _site(db, site_id, owner_user_id=None)
        if site.account_id != job.account_id:
            return None
        config = MailConfig.model_validate(record.config)
        payload = record.config
        if isinstance(job.params.get("cpanel"), dict):
            now = time()
            windows = job.params.get("cpanel_vacation_windows")
            changed = False
            for mailbox in config.mailboxes:
                window = (
                    windows.get(mailbox.local) if isinstance(windows, dict) else None
                )
                if mailbox.vacation is not None and not _open_import_window(
                    window, now
                ):
                    mailbox.vacation = None
                    changed = True
            if changed:
                payload = config.model_dump(mode="json")
        return (
            site_id,
            revision,
            {
                "user": account.username,
                "domain": site.domain,
                "site_id": site_id,
                "revision": revision,
                "mail_quota_mb": _mail_quota(db, account),
                **payload,
                "ownership_generation": tracking_generation(db, site_id),
            },
            _creates_entries(config, PublishedMail.from_record(record)),
            not config.has_entries()
            or db.get(MailDomainAuthorization, site_id) is not None,
        )


async def apply(
    engine: Engine,
    agent: AgentClient,
    require_license: Callable[[], None],
    job: Job,
) -> jobs.JobOutcome:
    target = await jobs.run_db_operation(_load_job, engine, job)
    if target is None:
        return jobs.JobOutcome(error="Mail update was superseded.")
    _, _, _, creates_entries, authorized = target
    if not authorized:
        return jobs.JobOutcome(error="The mail domain is not authorized.")
    try:
        if creates_entries:
            require_license()
    except LicenseRestricted:
        return jobs.JobOutcome(
            error="The license does not allow creating mail resources."
        )
    outcome = await _publish(agent, job, target, recovery=False)
    assert outcome is not None
    return outcome


async def recover(
    engine: Engine, agent: AgentClient, job: Job
) -> jobs.JobOutcome | None:
    target = await jobs.run_db_operation(_load_job, engine, job)
    if target is None:
        return jobs.JobOutcome(error="Mail update was superseded.")
    return await _publish(agent, job, target, recovery=True)


async def _publish(
    agent: AgentClient,
    job: Job,
    target: tuple[int, int, dict[str, JsonValue], bool, bool],
    *,
    recovery: bool,
) -> jobs.JobOutcome | None:
    site_id, revision, params, _, _ = target
    source = job.params.get("cpanel")
    try:
        if not recovery and isinstance(source, dict):
            result = await agent.call(
                "backup.cpanel_mail_apply",
                {**params, "cpanel": source},
                response_timeout=320,
            )
        else:
            result = await agent.call(RECONCILE if recovery else APPLY, params)
    except AgentNotFoundError:
        return jobs.JobOutcome(error="The agent did not publish this mail update.")
    except AgentError as exc:
        if recovery:
            return None
        return jobs.JobOutcome(
            error=exc.message
            if isinstance(source, dict)
            else "Mail settings could not be applied.",
            reconcile=True,
        )
    if not isinstance(result, dict) or result.get("revision") != revision:
        if recovery:
            return None
        return jobs.JobOutcome(
            error="The agent did not confirm the mail update.", reconcile=True
        )

    def complete(db: Session) -> bool:
        record = db.get(MailSettings, site_id)
        if record is None or record.revision != revision or record.job_id != job.id:
            return False
        was_applied = record.applied_revision == revision
        if isinstance(source, dict) and params.get("mailboxes") != record.config.get(
            "mailboxes"
        ):
            record.config = {**record.config, "mailboxes": params["mailboxes"]}
        config = MailConfig.model_validate(record.config)
        retained = {item.id for item in config.lists}
        for item in PublishedMail.from_record(record).lists:
            if item.id not in retained:
                db.execute(
                    delete(MailListMember).where(
                        MailListMember.generation == item.generation,
                        MailListMember.list_id == item.id,
                    )
                )
        record.applied_revision = revision
        record.applied_config = record.config
        if isinstance(source, dict) and not was_applied:
            reset = job.params.get("reset_mailboxes")
            site, account = _site(db, site_id, None)
            owner = db.get(User, account.owner_user_id)
            if (
                isinstance(reset, list)
                and reset
                and owner is not None
                and owner.id == job.params.get("owner_user_id")
                and owner.email
                and owner.email_verified_at
            ):
                db.add(
                    OutboxEmail(
                        to=owner.email,
                        template="cpanel_mail_reset",
                        context={
                            "mailboxes": [f"{local}@{site.domain}" for local in reset]
                        },
                    )
                )
        if not config.has_entries():
            from lpanel.services import mail_dns

            mail_dns.mail_cleared(db, tracking_generation(db, site_id))
            queued = db.scalar(
                select(AuditLog)
                .where(
                    AuditLog.action == "job.enqueue", AuditLog.target == f"job:{job.id}"
                )
                .order_by(AuditLog.id.desc())
                .limit(1)
            )
            if queued is not None and queued.details.get("action") == _ADMIN_CLEAR:
                audit(
                    db,
                    _ADMIN_CLEARED,
                    f"site:{site_id}",
                    user_id=queued.user_id,
                    ip=queued.ip,
                    details={**queued.details, "job_id": job.id},
                )
        return True

    return jobs.JobOutcome(persist=complete)


def usage_target(
    db: Session, site_id: int, local: str, owner_user_id: int | None
) -> dict[str, JsonValue]:
    db.rollback()
    with write_transaction(db):
        site, account = _site(db, site_id, owner_user_id)
        record = db.get(MailSettings, site_id)
        if record is None:
            raise MailSiteNotFound("Mailbox not found.")
        if owner_user_id is not None and record.revision != record.applied_revision:
            raise MailConflict("Wait for the mail settings to finish applying.")
        if not any(
            item.local == local for item in PublishedMail.from_record(record).mailboxes
        ):
            raise MailSiteNotFound("Mailbox not found.")
        if owner_user_id is not None:
            client_budgets.reserve(db, account.id, "mail_usage")
        return {
            "user": account.username,
            "domain": site.domain,
            "site_id": site.id,
            "local": local,
        }


class MailUsage(BaseModel):
    used_kib: int


async def read_usage(agent: AgentClient, target: dict[str, JsonValue]) -> MailUsage:
    result = await agent.call("mail.usage", target)
    if (
        not isinstance(result, dict)
        or type(used := result.get("used_kib")) is not int
        or used < 0
    ):
        raise AgentProtocolError("Agent returned invalid mail quota usage.")
    return MailUsage(used_kib=used)
