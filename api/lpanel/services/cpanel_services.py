import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from time import monotonic, sleep, time
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, Field, JsonValue, TypeAdapter
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentValidationError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Job, MailSettings, Site, User
from lpanel.services import accounts, dns, dns_settings, hosting_tools, mail, ssl
from lpanel.services.audit import audit

TIMEOUT = 320


class Autoresponder(BaseModel):
    source_rule: bool
    schedule_known: bool
    start: int | None
    stop: int | None

    def active(self, now: float) -> bool:
        return (
            self.source_rule
            and self.schedule_known
            and (self.start is None or self.start <= now)
            and (self.stop is None or now < self.stop)
        )


class SourceMailbox(mail.MailboxSettings):
    messages: int
    bytes: int
    reset_password: bool
    autoresponder: Autoresponder | None = None


class MailDomain(BaseModel):
    domain: str
    mailboxes: list[SourceMailbox]
    forwarders: list[mail.Forwarder]
    catch_all: str | None


class Zone(dns.DnsRecords):
    domain: str
    manual_review: bool = True


class Cron(BaseModel):
    line: int
    schedule: str
    php: bool
    path: str
    args: list[str]


class Inventory(BaseModel):
    mail: list[MailDomain] = Field(default_factory=list)
    dns: list[Zone] = Field(default_factory=list)
    cron: list[Cron] = Field(default_factory=list)
    certificates: list[str] = Field(default_factory=list)
    needs_certificate: list[str] = Field(default_factory=list)


class ServiceOutcome(BaseModel):
    applied: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)


class ServiceConflict(Exception):
    pass


@dataclass
class Import:
    db: Session
    engine: Engine
    agent: AgentClient
    settings: Settings
    database_path: Path
    job_id: int
    account_id: int
    owner_id: int
    actor_id: int
    ip: str
    username: str
    account_uid: int
    archive: str
    digest: str
    site_ids: dict[str, int]
    require_license: Callable[[], None]

    def source(self, domain: str) -> dict[str, JsonValue]:
        return {
            "archive": self.archive,
            "digest": self.digest,
            "user": self.username,
            "account_uid": self.account_uid,
            "domain": domain,
        }

    def site(self, domain: str) -> Site:
        site = self.db.get(Site, self.site_ids.get(domain, 0), populate_existing=True)
        if (
            site is None
            or site.account_id != self.account_id
            or site.domain != domain
            or site.pending_operation is not None
        ):
            raise ServiceConflict(f"{domain}: the imported site changed.")
        return site

    def apply(
        self,
        inventory: Inventory,
        php: str,
        done: dict[str, ServiceOutcome],
        record: Callable[[str, ServiceOutcome], None],
        log: Callable[[str], None],
    ) -> None:
        for domain in inventory.certificates:
            key = f"tls:{domain}"
            if key not in done:
                log(f"Installing the custom certificate for {domain}")
                record(key, self.certificate(domain))
        for domain in inventory.needs_certificate:
            key = f"tls:{domain}"
            if key not in done:
                record(key, self.needs_certificate(domain))
        for item in inventory.mail:
            key = f"mail:{item.domain}"
            if key not in done:
                log(f"Importing mail for {item.domain}")
                record(key, self.mail(item))
        if inventory.cron and "cron" not in done:
            log("Applying supported scheduled jobs")
            record("cron", self.cron(inventory.cron, php))
        if inventory.dns:
            settings = dns_settings.live(self.settings)
            if settings.dns_enabled and any(
                not zone.manual_review for zone in inventory.dns
            ):
                dns.reconcile_inventory(self.engine, settings)
            for zone in inventory.dns:
                key = f"dns:{zone.domain}"
                if key not in done:
                    log(f"Processing DNS for {zone.domain}")
                    record(key, self.zone(zone, settings))

    def needs_certificate(self, domain: str) -> ServiceOutcome:
        self.require_license()
        with self.db.begin():
            site = self.site(domain)
            if site.ssl_enabled:
                return ServiceOutcome(
                    skipped=[f"{domain}: existing certificate retained."]
                )
            actor = self.db.get(User, self.actor_id)
        job = ssl.enqueue_issue(self.db, site.id, actor, self.ip)
        if job is None:
            raise ServiceConflict(f"{domain}: the certificate target is unavailable.")
        return ServiceOutcome(
            applied=[f"{domain}: needs certificate. ACME issuance was queued."]
        )

    def certificate(self, domain: str) -> ServiceOutcome:
        self.require_license()
        with accounts.lock_existing(self.db, self.database_path, self.account_id):
            with self.db.begin():
                site = self.site(domain)
                target = ssl.find_target(self.db, site.id)
                if target is None:
                    raise ServiceConflict(
                        f"{domain}: the certificate target is unavailable."
                    )
            try:
                reply = asyncio.run(
                    self.agent.call(
                        "backup.cpanel_certificate",
                        self.source(domain),
                        response_timeout=TIMEOUT,
                    )
                )
            except AgentValidationError:
                return self.needs_certificate(domain)
            except AgentConflictError as exc:
                if exc.message in {
                    "the site already has a certificate",
                    "the site already has a custom certificate",
                }:
                    return ServiceOutcome(
                        skipped=[f"{domain}: existing certificate retained."]
                    )
                raise
            expires = ssl.parse_timestamp(reply, "expires_at")
            with write_transaction(self.db):
                if not ssl.record_outcome(self.db, target, expires, None):
                    raise ServiceConflict(f"{domain}: the certificate target changed.")
                audit(
                    self.db,
                    "cpanel.ssl",
                    f"site:{site.id}",
                    user_id=self.actor_id,
                    ip=self.ip,
                )
        return ServiceOutcome(applied=[f"{domain}: custom TLS certificate installed."])

    def _mail_job(self, site_id: int, catch_all: str | None) -> int | None:
        with write_transaction(self.db):
            record = self.db.get(MailSettings, site_id)
            if record is None:
                return None
            child = self.db.get(Job, record.job_id)
            if child is None or child.params.get("import_id") != self.job_id:
                if (
                    record.revision == record.applied_revision
                    and not mail.MailConfig.model_validate(record.config).has_entries()
                ):
                    return None
                raise mail.MailConflict("Existing destination mail settings retained.")
            if child.status == "failed":
                if record.config.get("catch_all") and catch_all is None:
                    raise ServiceConflict(
                        "The failed mail import contains a catch-all that requires review. "
                        "Have an administrator clear the failed mail settings before retrying."
                    )
                child.status = "queued"
                child.error = None
                child.finished_at = None
                audit(
                    self.db,
                    "cpanel.mail_retry",
                    f"job:{child.id}",
                    user_id=self.actor_id,
                    ip=self.ip,
                )
            return child.id

    def mail(self, item: MailDomain) -> ServiceOutcome:
        domain = item.domain
        if not self.settings.mail_hosting or domain not in self.site_ids:
            reason = (
                "Mail hosting is disabled."
                if not self.settings.mail_hosting
                else "Mail hosting requires a primary site domain."
            )
            return ServiceOutcome(skipped=[f"{domain}: {reason}"])
        self.require_license()
        now = time()
        active_vacations: dict[str, JsonValue] = {
            box.local: {
                "start": box.autoresponder.start,
                "stop": box.autoresponder.stop,
            }
            for box in item.mailboxes
            if box.vacation
            and box.autoresponder is not None
            and box.autoresponder.active(now)
        }
        with accounts.lock_existing(self.db, self.database_path, self.account_id):
            with self.db.begin():
                site_id = self.site(domain).id
                record = self.db.get(MailSettings, site_id)
                revision = record.revision if record else 0
            try:
                job = self._mail_job(site_id, item.catch_all)
                if job is None:
                    edit = mail.MailEdit(
                        revision=revision,
                        mailboxes=[
                            mail.MailboxEdit.model_validate(
                                {
                                    "local": box.local,
                                    "quota_mb": box.quota_mb,
                                    "vacation": box.vacation
                                    if box.local in active_vacations
                                    else None,
                                }
                            )
                            for box in item.mailboxes
                        ],
                        forwarders=item.forwarders,
                        catch_all=item.catch_all,
                    )
                    source = self.source(domain)
                    compatible = {
                        box.local for box in item.mailboxes if not box.reset_password
                    }
                    hashes = {}
                    if compatible:
                        reading = asyncio.run(
                            self.agent.call(
                                "backup.cpanel_mail_hashes",
                                source,
                                response_timeout=TIMEOUT,
                            )
                        )
                        hashes = {
                            local: value
                            for local, value in TypeAdapter(dict[str, str])
                            .validate_python(reading)
                            .items()
                            if local in compatible
                        }
                        if hashes.keys() != compatible:
                            raise ServiceConflict(
                                f"{domain}: the source mailbox credentials changed."
                            )
                    job = mail.queue_cpanel_import(
                        self.db,
                        site_id,
                        edit,
                        hashes,
                        source,
                        settings=self.settings,
                        import_id=self.job_id,
                        account_id=self.account_id,
                        actor_id=self.actor_id,
                        ip=self.ip,
                        vacation_windows=active_vacations,
                    )
            except (mail.InvalidMail, mail.MailConflict) as exc:
                return ServiceOutcome(skipped=[f"{domain}: {exc}"])
        deadline = monotonic() + TIMEOUT + 15
        while monotonic() < deadline:
            with self.db.begin():
                child = self.db.get_one(Job, job, populate_existing=True)
                if child.status == "ok":
                    published = mail.PublishedMail.from_record(
                        self.db.get_one(MailSettings, site_id, populate_existing=True)
                    )
                    break
                if child.status == "failed":
                    raise ServiceConflict(
                        f"{domain}: {child.error or 'mail publication failed.'}"
                    )
            sleep(0.5)
        else:
            raise ServiceConflict(
                f"{domain}: mail publication is pending. Resume this import after it settles."
            )
        enabled_vacations = {box.local for box in published.mailboxes if box.vacation}
        inactive_vacations = [
            f"{box.local}@{domain}: autoresponder imported disabled. Review its source schedule."
            for box in item.mailboxes
            if (box.autoresponder is not None or box.vacation)
            and box.local not in enabled_vacations
        ]
        return ServiceOutcome(
            applied=[
                f"{domain}: imported {len(item.mailboxes)} mailboxes, {sum(box.messages for box in item.mailboxes)} messages and {len(item.forwarders) + (item.catch_all is not None)} forwarding rules."
            ],
            skipped=inactive_vacations
            + [
                f"{box.local}@{domain}: set a new mailbox password in the client panel."
                for box in item.mailboxes
                if box.reset_password
            ],
        )

    def cron(self, entries: list[Cron], php: str) -> ServiceOutcome:
        with self.db.begin():
            owner = self.db.get_one(User, self.owner_id)
        current = hosting_tools.cron_settings(
            self.db, self.agent, self.database_path, self.account_id, owner
        )
        if current.legacy_jobs:
            return ServiceOutcome(
                skipped=["Cron: existing legacy jobs require manual migration."]
            )
        jobs = list(current.jobs)
        ids = {job.id for job in jobs}
        outcome = ServiceOutcome()
        for entry in entries:
            if entry.args:
                outcome.skipped.append(
                    f"Cron line {entry.line}: command arguments require manual migration."
                )
                continue
            identifier = uuid5(
                NAMESPACE_URL, f"lpanel/cpanel/{self.job_id}/cron/{entry.line}"
            ).hex
            if identifier in ids:
                outcome.applied.append(f"Cron line {entry.line}: imported.")
                continue
            if len(jobs) >= current.limit or (
                entry.php and php not in current.php_versions
            ):
                outcome.skipped.append(
                    f"Cron line {entry.line}: plan limit or PHP CLI version unavailable."
                )
                continue
            kind = (
                hosting_tools.PhpCronJob(type="php", php_version=php, script=entry.path)
                if entry.php
                else hosting_tools.ScriptCronJob(type="script", path=entry.path)
            )
            jobs.append(
                hosting_tools.CronJob(
                    id=identifier,
                    schedule=entry.schedule,
                    kind=kind,
                    args=[],
                    mail_output=False,
                )
            )
            outcome.applied.append(
                f"Cron line {entry.line}: imported with output email disabled."
            )
        if jobs != current.jobs:
            hosting_tools.save_cron_settings(
                self.db,
                self.agent,
                self.database_path,
                self.account_id,
                owner,
                hosting_tools.CronSettings(revision=current.revision, jobs=jobs),
                self.ip,
                self.require_license,
                actor_id=self.actor_id,
            )
        return outcome

    def zone(self, zone: Zone, settings: Settings) -> ServiceOutcome:
        domain = zone.domain
        if not settings.dns_enabled:
            return ServiceOutcome(
                skipped=[
                    f"{domain}: hosted DNS is disabled. Review the source records in the preview."
                ]
            )
        if zone.manual_review:
            return ServiceOutcome(
                skipped=[f"{domain}: review the source zone before manual publication."]
            )
        if not zone.records:
            return ServiceOutcome(
                skipped=[f"{domain}: no supported source DNS records."]
            )
        self.require_license()
        with accounts.lock_existing(self.db, self.database_path, self.account_id):
            try:
                with self.db.begin():
                    current = dns.get_zone(self.db, domain, self.owner_id)
                    if (
                        current.account_id != self.account_id
                        or current.site_id not in self.site_ids.values()
                    ):
                        raise dns.ZoneConflict(
                            "The zone is outside the imported sites."
                        )
                    dns.require_authority(self.db, current, settings)
                    revision = current.revision
                    records = dns.record_json(zone.records)
                    if records == current.records:
                        return self._dns_status(
                            domain, current.published_revision == revision
                        )
                    if current.records != dns.record_json(
                        dns.read_template(self.db, settings).records
                    ):
                        raise dns.ZoneConflict("Existing DNS records retained.")
                    params = dns.zone_params(domain, current.nameservers, records)
                asyncio.run(self.agent.call("dns.validate", params))
                dns.change_zone(
                    self.db,
                    domain,
                    dns.DnsChange(records=zone.records, revision=revision),
                    self.owner_id,
                    self.ip,
                    settings=settings,
                    authorize_add=self.require_license,
                    actor_id=self.actor_id,
                    expected_account=self.account_id,
                )
            except (
                dns.DnsUnavailable,
                dns.ZoneConflict,
                dns.ZoneMissing,
                AgentValidationError,
            ) as exc:
                return ServiceOutcome(skipped=[f"{domain}: {exc}"])
        return self._dns_status(domain, False)

    @staticmethod
    def _dns_status(domain: str, published: bool) -> ServiceOutcome:
        state = "published" if published else "queued for publication"
        return ServiceOutcome(applied=[f"{domain}: DNS records {state}."])
