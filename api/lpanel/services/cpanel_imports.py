import asyncio
import hmac
import re
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import Engine, Select, func, or_, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.models import Account, Database, Job, PendingAccountCreate, Plan, Site, User
from lpanel.routers.jobs import JobView
from lpanel.services import (
    accounts,
    backups,
    cpanel_intake,
    cpanel_services,
    databases,
    dns_settings,
    hosting_tools,
    jobs,
    php_policy,
    sites,
)
from lpanel.services.audit import audit

PREVIEW = "cpanel.preview"
IMPORT = "cpanel.import"
TIMEOUT = 320
ReferenceId = Annotated[int, Field(strict=True, ge=1, le=2**63 - 1)]
ArchiveId = Annotated[str, Field(pattern=cpanel_intake.ARCHIVE_ID)]


class ImportConflict(Exception):
    pass


class ExistingTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["existing"]
    account_id: ReferenceId


class NewTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["new"]
    owner_user_id: ReferenceId
    plan_id: ReferenceId
    username: str = Field(pattern=accounts.USERNAME_PATTERN)


class PreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    archive: ArchiveId
    target: Annotated[ExistingTarget | NewTarget, Field(discriminator="kind")]


class ApacheAccess(BaseModel):
    manual_review: bool = False
    denied: list[str] = Field(default_factory=list)
    basic: list[str] = Field(default_factory=list)


class StartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    acknowledge_apache: list[str] = Field(default_factory=list, max_length=64)


class SourceSite(BaseModel):
    domain: str
    aliases: list[str]
    docroot: str
    php: str | None
    access: ApacheAccess = Field(default_factory=ApacheAccess)


class SourceGrant(BaseModel):
    user: str
    privileges: Annotated[list[str], Field(min_length=1)]


class SourceDatabase(BaseModel):
    source: str
    local_grant: SourceGrant | None
    unsupported: str | None


class Inventory(BaseModel):
    source_user: str
    sites: list[SourceSite]
    databases: list[SourceDatabase]
    unsupported: list[str]
    file_bytes: int
    file_entries: int
    skipped_links: int
    services: cpanel_services.Inventory = Field(
        default_factory=cpanel_services.Inventory
    )


class Inspection(BaseModel):
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    inventory: Inventory


class DatabaseMapping(BaseModel):
    source: str
    source_user: str | None
    name: str
    db_user: str
    privileges: Annotated[list[str], Field(min_length=1)] | None = None


class ImportPreview(BaseModel):
    username: str
    plan_id: int
    owner_user_id: int
    php_version: str | None
    sites: list[SourceSite]
    databases: list[DatabaseMapping]
    file_bytes: int
    file_entries: int
    skipped_links: int
    conflicts: list[str]
    unsupported: list[str]
    services: cpanel_services.Inventory = Field(
        default_factory=cpanel_services.Inventory
    )
    dns_enabled: bool = False
    mail_enabled: bool = False


class FinalReport(BaseModel):
    applied: list[str]
    skipped: list[str]


class ImportView(BaseModel):
    preview: JobView
    report: ImportPreview | None
    run: JobView | None
    final_report: FinalReport | None = None
    apache_holds: list[str] = Field(default_factory=list)
    dns_holds: dict[str, int] = Field(default_factory=dict)


def request_preview(db: Session, data: PreviewRequest, user: int, ip: str) -> Job:
    with cpanel_intake.lease(data.archive), write_transaction(db):
        return jobs.enqueue(
            db,
            PREVIEW,
            {"request": data.model_dump(mode="json")},
            user_id=user,
            ip=ip,
            audit_details={"action": PREVIEW},
        )


def _run_query(preview_id: int) -> Select[tuple[Job]]:
    return select(Job).where(
        Job.kind == IMPORT, Job.params["preview_id"].as_integer() == preview_id
    )


def view(db: Session, preview: Job) -> ImportView:
    report = (
        preview.result.get("report")
        if preview.status == "ok" and preview.result
        else None
    )
    run = db.scalar(_run_query(preview.id))
    final = (run.result or {}).get("final_report") if run else None
    site_ids = run.params.get("site_ids") if run else None
    imported = (
        db.scalars(
            select(Site).where(
                Site.id.in_(value for value in site_ids.values() if type(value) is int)
            )
        ).all()
        if isinstance(site_ids, dict)
        else []
    )
    return ImportView(
        preview=JobView.model_validate(preview),
        report=ImportPreview.model_validate(report) if report is not None else None,
        run=JobView.model_validate(run) if run is not None else None,
        final_report=FinalReport.model_validate(final) if final is not None else None,
        apache_holds=[
            site.domain
            for site in imported
            if (site.site_tools or {}).get("import_hold") is True
        ],
        dns_holds={
            name: site.id for site in imported for name in site.dns_import_hold or []
        },
    )


def _completed_preview(
    db: Session, preview_id: int
) -> tuple[PreviewRequest, ImportPreview]:
    preview = db.get(Job, preview_id, populate_existing=True)
    if (
        preview is None
        or preview.kind != PREVIEW
        or preview.status != "ok"
        or preview.result is None
    ):
        raise ImportConflict("A completed cPanel preview is required.")
    return (
        PreviewRequest.model_validate(preview.params.get("request")),
        ImportPreview.model_validate(preview.result.get("report")),
    )


def start(
    db: Session,
    preview_id: int,
    user: int,
    ip: str,
    acknowledge: list[str] | None = None,
) -> Job:
    with db.begin():
        archive = _completed_preview(db, preview_id)[0].archive
    with cpanel_intake.lease(archive), write_transaction(db):
        request, report = _completed_preview(db, preview_id)
        if request.archive != archive:
            raise ImportConflict("The cPanel preview changed. Review it again.")
        if report.conflicts or report.php_version is None:
            raise ImportConflict(
                "Resolve the conflicts in the cPanel preview before importing."
            )
        approved = set(acknowledge or [])
        if approved - {
            site.domain for site in report.sites if site.access.manual_review
        }:
            raise ImportConflict(
                "Acknowledge only the sites flagged for Apache access review."
            )
        job = db.scalar(_run_query(preview_id))
        old = job.params.get("acknowledged_apache") if job is not None else None
        previous = (
            {name for name in old if isinstance(name, str)}
            if isinstance(old, list)
            else set()
        )
        added = sorted(approved - previous)
        if (
            job is not None
            and job.status != "failed"
            and (job.status != "ok" or not added)
        ):
            return job
        if added:
            audit(
                db,
                "cpanel.apache_acknowledged",
                f"job:{preview_id}",
                user_id=user,
                ip=ip,
                details={"domains": added},
            )
        if any(item.privileges is None for item in report.databases):
            raise ImportConflict(
                "Create a new cPanel preview to review database grants. "
                "Databases from an earlier import may require administrator reconciliation."
            )
        active = db.scalar(
            select(Job.id)
            .where(
                Job.kind == IMPORT,
                Job.status.in_(("queued", "running")),
                Job.params["username"].as_string() == report.username,
            )
            .limit(1)
        )
        if active is not None:
            raise ImportConflict(
                "Another import is queued or running for this account."
            )
        if job is None:
            return jobs.enqueue(
                db,
                IMPORT,
                {
                    "preview_id": preview_id,
                    "username": report.username,
                    "user_id": user,
                    "ip": ip,
                    "acknowledged_apache": sorted(approved),
                },
                user_id=user,
                ip=ip,
                audit_details={"action": IMPORT, "preview_id": preview_id},
            )
        job.status = "queued"
        job.error = None
        job.finished_at = None
        job.params = {
            **job.params,
            "user_id": user,
            "ip": ip,
            "acknowledged_apache": sorted(approved | previous),
        }
        audit(db, "cpanel.resume", f"job:{job.id}", user_id=user, ip=ip)
        return job


def _database_identifier(value: str, source: str, target: str, max_length: int) -> str:
    suffix = value.removeprefix(f"{source}_").lower()
    if not re.fullmatch(rf"[a-z0-9]{{1,{max_length}}}", suffix):
        suffix = "m" + sha256(value.encode()).hexdigest()[: max_length - 1]
    return f"{target}_{suffix}"


def _mappings(
    inventory: Inventory, username: str, percona: bool
) -> list[DatabaseMapping]:
    result: list[DatabaseMapping] = []
    used: set[str] = set()
    limit = max(1, min(16, 31 - len(username))) if percona else 16
    for item in inventory.databases:
        if item.unsupported is not None:
            continue
        name = _database_identifier(item.source, inventory.source_user, username, 16)
        grant = item.local_grant
        source_user = grant.user if grant else None
        login = _database_identifier(
            source_user or item.source, inventory.source_user, username, limit
        )
        if login in used:
            login = _database_identifier(
                item.source, inventory.source_user, username, limit
            )
        used.add(login)
        result.append(
            DatabaseMapping(
                source=item.source,
                source_user=source_user,
                name=name,
                db_user=login,
                privileges=grant.privileges if grant else ["SELECT"],
            )
        )
    return result


def _target(
    db: Session, target: ExistingTarget | NewTarget
) -> tuple[Account | None, Plan, User, str]:
    if isinstance(target, ExistingTarget):
        account = accounts.get(db, target.account_id)
        accounts.require_available(account)
        if account.status != "active":
            raise ImportConflict(
                "Reactivate the target hosting account before importing."
            )
        return (
            account,
            db.get_one(Plan, account.plan_id),
            db.get_one(User, account.owner_user_id),
            account.username,
        )
    plan = db.get(Plan, target.plan_id)
    owner = db.get(User, target.owner_user_id)
    if plan is None or owner is None or owner.role != "client":
        raise ImportConflict("Select a hosting plan and an existing client owner.")
    if plan.reseller_id is not None and plan.reseller_id != owner.reseller_id:
        raise ImportConflict("This hosting plan belongs to a different reseller.")
    if owner.reseller_id is not None and owner.email_verified_at is None:
        raise ImportConflict("The client must accept their reseller invitation first.")
    return None, plan, owner, target.username


def _account_identity(agent: AgentClient, username: str) -> int:
    reply = asyncio.run(agent.call("backup.identity", {"user": username}))
    uid = reply.get("uid") if isinstance(reply, dict) else None
    if type(uid) is not int or uid < 1000:
        raise ImportConflict("Could not verify the target account's Unix identity.")
    return uid


def _file_args(
    request: PreviewRequest, digest: str, username: str, uid: int, *, check: bool
) -> dict[str, JsonValue]:
    return {
        "archive": request.archive,
        "digest": digest,
        "user": username,
        "account_uid": uid,
        "check_only": check,
    }


def _restore_blocker(agent: AgentClient) -> str | None:
    try:
        status = asyncio.run(backups.database_restore_status(agent))
    except AgentError as exc:
        return f"Could not verify bounded database restore availability. {exc.message}"
    if status.reason is not None:
        return f"Bounded database restore is unavailable because {status.reason}."
    return None


def _preview(
    db: Session,
    agent: AgentClient,
    settings: Settings,
    request: PreviewRequest,
    inspection: Inspection,
) -> ImportPreview:
    inventory = inspection.inventory
    versions, default = asyncio.run(php_policy.installed(agent))
    conflicts: list[str] = []
    with db.begin():
        account, plan, owner, username = _target(db, request.target)
        if account is None and (
            username == "postgres"
            or db.scalar(select(Account.id).where(Account.username == username))
            is not None
            or db.get(PendingAccountCreate, username) is not None
        ):
            conflicts.append("This account username is already in use or reserved.")
        percona = settings.mysql_provider == "percona"
        if account is None and percona and len(username) > 15:
            conflicts.append("Percona hosting usernames are limited to 15 characters.")
        mapped = _mappings(inventory, username, percona)
        if len({item.name for item in mapped}) != len(mapped) or len(
            {item.db_user for item in mapped}
        ) != len(mapped):
            conflicts.append(
                "The archive contains database names or users that map to the same target."
            )
        allowed = php_policy.for_plan(db, plan, versions)
        current_sites = (
            []
            if account is None
            else list(db.scalars(select(Site).where(Site.account_id == account.id)))
        )
        existing_php = {site.php_version for site in current_sites}
        desired = inventory.sites[0].php
        php_version = (
            next(iter(existing_php))
            if len(existing_php) == 1
            else desired
            if desired in allowed
            else php_policy.default_for(plan, allowed, default)
        )
        if len(existing_php) > 1 or php_version not in allowed:
            conflicts.append(
                "No compatible PHP-FPM version is available for the account and plan."
            )
        if len(current_sites) + len(inventory.sites) > plan.max_sites:
            conflicts.append("The hosting plan does not have enough site slots.")
        if inventory.file_bytes > plan.disk_mb * 1024**2 or (
            plan.inode_limit is not None and inventory.file_entries > plan.inode_limit
        ):
            conflicts.append(
                "The archive's home files exceed the plan's storage or inode limit."
            )
        for site in inventory.sites:
            try:
                sites._check_names(
                    db,
                    owner.id,
                    site.domain,
                    site.aliases,
                    settings,
                    # A new account cannot share hosted names with any other account.
                    account_id=account.id if account is not None else 0,
                )
            except (sites.SiteConflict, sites.SiteValidationError) as exc:
                conflicts.append(f"{site.domain} — {exc}")
        if account is None:
            existing_database_count = 0
        else:
            existing_database_count = (
                db.scalar(
                    select(func.count())
                    .select_from(Database)
                    .where(Database.account_id == account.id)
                )
                or 0
            )
        if existing_database_count + len(mapped) > plan.max_databases:
            conflicts.append("The hosting plan does not have enough database slots.")
        for item in mapped:
            if db.scalar(
                select(Database.id).where(
                    or_(Database.name == item.name, Database.db_user == item.db_user)
                )
            ):
                conflicts.append(
                    f"{item.name} — database name or login is already in use."
                )
    if mapped and (blocker := _restore_blocker(agent)) is not None:
        conflicts.append(blocker)
    if account is not None and not conflicts:
        try:
            uid = _account_identity(agent, username)
            asyncio.run(
                agent.call(
                    "backup.cpanel_files",
                    _file_args(request, inspection.digest, username, uid, check=True),
                    response_timeout=TIMEOUT,
                )
            )
        except AgentError as exc:
            conflicts.append(exc.message)
    unsupported = inventory.unsupported + [
        f"{item.source} — {item.unsupported}"
        for item in inventory.databases
        if item.unsupported
    ]
    if any(site.php and site.php != php_version for site in inventory.sites):
        unsupported.append(
            "Some source PHP versions differ from the selected account-wide version."
        )
    dns_enabled = (
        dns_settings.live(settings).dns_enabled if inventory.services.dns else False
    )
    if inventory.services.dns and not dns_enabled:
        unsupported.append(
            "Hosted DNS is disabled. Source records are available in this preview."
        )
    mail_enabled = settings.mail_hosting if inventory.services.mail else False
    if inventory.services.mail and not mail_enabled:
        unsupported.append(
            "Mail hosting is disabled. Mail domains and messages will be skipped."
        )
    return ImportPreview(
        username=username,
        plan_id=plan.id,
        owner_user_id=owner.id,
        php_version=php_version,
        sites=inventory.sites,
        databases=mapped,
        file_bytes=inventory.file_bytes,
        file_entries=inventory.file_entries,
        skipped_links=inventory.skipped_links,
        conflicts=conflicts,
        unsupported=unsupported,
        services=inventory.services,
        dns_enabled=dns_enabled,
        mail_enabled=mail_enabled,
    )


def preview_job(
    engine: Engine, agent: AgentClient, settings: Settings, job: Job
) -> jobs.JobOutcome:
    try:
        request = PreviewRequest.model_validate(job.params.get("request"))
        with (
            cpanel_intake.lease(request.archive),
            Session(engine, expire_on_commit=False) as db,
        ):
            inspection = Inspection.model_validate(
                asyncio.run(
                    agent.call(
                        "backup.cpanel_inspect",
                        {"archive": request.archive},
                        response_timeout=TIMEOUT,
                    )
                )
            )
            report = _preview(db, agent, settings, request, inspection)
        return jobs.JobOutcome(
            {"digest": inspection.digest, "report": report.model_dump(mode="json")}
        )
    except AgentError as exc:
        return jobs.JobOutcome(error=exc.message)
    except (
        ImportConflict,
        cpanel_intake.IntakeError,
        accounts.AccountConflict,
        accounts.AccountNotFound,
    ) as exc:
        return jobs.JobOutcome(error=str(exc))
    except ValidationError:
        return jobs.JobOutcome(error="The cPanel preview data could not be read.")


def _log(engine: Engine, id: int, lines: list[dict[str, str]], text: str) -> None:
    lines.append({"at": datetime.now(UTC).isoformat(), "text": text})
    del lines[:-200]
    jobs.save_progress(engine, id, {"lines": lines})


def _checkpoint(db: Session, id: int, **state: JsonValue) -> None:
    with write_transaction(db):
        _save_state(db, id, **state)


def _save_state(db: Session, id: int, **state: JsonValue) -> None:
    job = db.get_one(Job, id, populate_existing=True)
    job.params = {**job.params, **state}


def _check_account(db: Session, account_id: int, report: ImportPreview) -> None:
    account = db.get(Account, account_id, populate_existing=True)
    if account is None:
        raise ImportConflict("The target hosting account was removed.")
    accounts.require_available(account)
    if (
        account.username,
        account.plan_id,
        account.owner_user_id,
        account.status,
    ) != (report.username, report.plan_id, report.owner_user_id, "active"):
        raise ImportConflict("The hosting account or plan changed after preview.")


def _import(
    db: Session,
    engine: Engine,
    agent: AgentClient,
    settings: Settings,
    database_path: Path,
    licensing: LicenseService,
    job: Job,
    lines: list[dict[str, str]],
) -> None:
    with db.begin():
        preview = db.get_one(Job, int(str(job.params["preview_id"])))
        request = PreviewRequest.model_validate(preview.params["request"])
        if preview.result is None:
            raise ImportConflict("The cPanel preview is unavailable.")
        report = ImportPreview.model_validate(preview.result["report"])
        digest = str(preview.result["digest"])
    with cpanel_intake.lease(request.archive):
        started = job.params.get("started") is True
        if (
            not started
            or job.params.get("import_safety") != 1
            or job.params.get("services_reviewed") is not True
        ):
            _log(engine, job.id, lines, "Verifying the archive and dry-run report")
            inspection = Inspection.model_validate(
                asyncio.run(
                    agent.call(
                        "backup.cpanel_inspect",
                        {"archive": request.archive},
                        response_timeout=TIMEOUT,
                    )
                )
            )
            if inspection.digest != digest:
                raise ImportConflict("The cPanel archive changed after preview.")
            if started:
                # Earlier service previews can predate the catch-all, cron and
                # DNSSEC checks. Keep the verified file and database mappings.
                report.services = inspection.inventory.services
                report.sites = inspection.inventory.sites
                _checkpoint(
                    db,
                    job.id,
                    skipped_after_recheck=[*inspection.inventory.unsupported],
                )
            else:
                refreshed = _preview(db, agent, settings, request, inspection)
                if refreshed.conflicts:
                    raise ImportConflict(" ".join(refreshed.conflicts))
                if refreshed != report:
                    raise ImportConflict(
                        "The destination changed. Review a new preview before importing."
                    )
                _checkpoint(
                    db, job.id, started=True, services_reviewed=True, import_safety=1
                )
        if started:
            _log(engine, job.id, lines, "Resuming from the last completed step")
            done = job.params.get("restored")
            if (
                any(
                    not isinstance(done, list) or item.name not in done
                    for item in report.databases
                )
                and (blocker := _restore_blocker(agent)) is not None
            ):
                raise ImportConflict(blocker)
        _apply(
            db,
            engine,
            agent,
            settings,
            database_path,
            licensing,
            job,
            lines,
            request,
            report,
            digest,
        )


def _site_tools(
    site: SourceSite,
    reply: JsonValue,
    hold: bool,
) -> hosting_tools.SiteToolsState | None:
    if not (site.access.denied or site.access.basic):
        if not hold:
            return None
        return hosting_tools.SiteToolsState(
            revision=1,
            redirects=[],
            errors=[],
            protection=[],
            import_hold=True,
        )
    if (
        not isinstance(reply, dict)
        or reply.get("manual_review") != site.access.manual_review
    ):
        raise ImportConflict(f"{site.domain}: the Apache access review changed.")
    rules = hosting_tools.SiteToolsState.model_validate(reply.get("rules"))
    if (
        rules.denied != site.access.denied
        or [rule.path for rule in rules.protection] != site.access.basic
    ):
        raise ImportConflict(f"{site.domain}: the Apache access rules changed.")
    rules.import_hold = hold
    return rules


def _apply(
    db: Session,
    engine: Engine,
    agent: AgentClient,
    settings: Settings,
    database_path: Path,
    licensing: LicenseService,
    job: Job,
    lines: list[dict[str, str]],
    request: PreviewRequest,
    report: ImportPreview,
    digest: str,
) -> None:
    if report.conflicts or report.php_version is None:
        raise ImportConflict("The cPanel preview still contains unresolved conflicts.")
    if any(item.privileges is None for item in report.databases):
        raise ImportConflict(
            "This cPanel preview predates database grant verification. "
            "Review the destination databases before creating a new preview."
        )
    licensing.require_active()
    actor = int(str(job.params["user_id"]))
    ip = str(job.params["ip"])
    if isinstance(request.target, NewTarget):
        _log(engine, job.id, lines, f"Provisioning hosting account {report.username}")
        reserved = job.params.get("account_id")
        account = accounts.create(
            db,
            agent,
            database_path=database_path,
            owner_user_id=report.owner_user_id,
            plan_id=report.plan_id,
            username=report.username,
            user_id=actor,
            ip=ip,
            provision_job_id=job.id,
            reserved_account_id=reserved if type(reserved) is int else None,
            publish_job_account=False,
        )
        account_id = account.id
    else:
        account_id = request.target.account_id
    with accounts.lock_existing(db, database_path, account_id):
        with db.begin():
            _check_account(db, account_id, report)
        uid = _account_identity(agent, report.username)
        saved_uid = job.params.get("account_uid")
        if saved_uid is None:
            _checkpoint(db, job.id, account_uid=uid)
        elif saved_uid != uid:
            raise ImportConflict("The target account's Unix identity changed.")
    done = job.params.get("restored")
    restored = list(done) if isinstance(done, list) else []
    for item in report.databases:
        if item.name in restored:
            continue
        licensing.require_active()
        _log(engine, job.id, lines, f"Provisioning and restoring {item.name}")
        secret = settings.secret_key.get_secret_value()
        if not secret:
            raise ImportConflict(
                "The panel secret key is required to provision database logins."
            )
        password = hmac.digest(
            secret.encode(), f"cpanel-import:{job.id}:{item.name}".encode(), "sha256"
        ).hex()
        database, _ = databases.create(
            db,
            agent,
            database_path=database_path,
            account_id=account_id,
            name=item.name,
            db_user=item.db_user,
            password=password,
            secret_key=secret,
            user_id=actor,
            ip=ip,
            provision_job_id=job.id,
            provision_plan_id=report.plan_id,
            privileges=item.privileges,
        )
        with accounts.lock_existing(db, database_path, account_id):
            with db.begin():
                _check_account(db, account_id, report)
                current = db.get(Database, database.id, populate_existing=True)
                if (
                    current is None
                    or current.account_id != account_id
                    or current.name != item.name
                    or current.db_user != item.db_user
                    or current.engine != "mariadb"
                    or current.pending_operation is not None
                ):
                    raise ImportConflict("The reserved database changed during import.")
            result = asyncio.run(
                agent.call(
                    "backup.cpanel_database",
                    {
                        "archive": request.archive,
                        "digest": digest,
                        "user": report.username,
                        "account_uid": uid,
                        "source": item.source,
                        "password": password,
                        "database": {
                            "id": database.id,
                            "name": item.name,
                            "db_user": item.db_user,
                        },
                    },
                    response_timeout=TIMEOUT,
                )
            )
            if result != {}:
                raise ImportConflict(
                    "The agent did not confirm the cPanel database restore."
                )
            restored.append(item.name)
            _checkpoint(db, job.id, restored=list(restored))
    saved_sites = job.params.get("site_ids")
    acknowledged = job.params.get("acknowledged_apache")
    approved = (
        {item for item in acknowledged if isinstance(item, str)}
        if isinstance(acknowledged, list)
        else set()
    )
    manual_dns = {zone.domain for zone in report.services.dns if zone.manual_review}
    if job.params.get("sites_reserved") is not True:
        pending_sites = [
            site
            for site in report.sites
            if not isinstance(saved_sites, dict)
            or type(saved_sites.get(site.domain)) is not int
        ]
        access: JsonValue = {}
        if any(site.access.denied or site.access.basic for site in pending_sites):
            access = asyncio.run(
                agent.call(
                    "backup.cpanel_access",
                    {
                        "archive": request.archive,
                        "digest": digest,
                        "user": report.username,
                        "account_uid": uid,
                    },
                    response_timeout=TIMEOUT,
                )
            )
        entries = []
        for site in pending_sites:
            hold = site.access.manual_review and site.domain not in approved
            tools = _site_tools(
                site,
                access.get(site.domain) if isinstance(access, dict) else None,
                hold,
            )
            entries.append(
                sites.ImportedSite(
                    domain=site.domain,
                    aliases=site.aliases,
                    tools=tools.model_dump(mode="json") if tools else None,
                    protected_paths=sorted(rule.path for rule in tools.protection)
                    if tools and tools.protection
                    else None,
                    hold_dns=bool(
                        manual_dns.intersection((site.domain, *site.aliases))
                    ),
                )
            )
        if entries:
            with accounts.lock_existing(db, database_path, account_id):
                with db.begin():
                    _check_account(db, account_id, report)
                sites.reserve_cpanel_sites(
                    db,
                    settings,
                    account_id,
                    job.id,
                    report.php_version,
                    entries,
                    actor,
                    ip,
                )
        _checkpoint(db, job.id, sites_reserved=True)
    if job.params.get("files_published") is not True:
        _log(
            engine,
            job.id,
            lines,
            "Staging and publishing home files and document roots",
        )
        with accounts.lock_existing(db, database_path, account_id):
            with db.begin():
                _check_account(db, account_id, report)
            asyncio.run(
                agent.call(
                    "backup.cpanel_files",
                    {
                        **_file_args(
                            request, digest, report.username, uid, check=False
                        ),
                        "import_id": job.id,
                    },
                    response_timeout=TIMEOUT,
                )
            )
            _checkpoint(db, job.id, files_published=True)
    site_ids: dict[str, int] = {}
    for site in report.sites:
        retained = (
            saved_sites.get(site.domain) if isinstance(saved_sites, dict) else None
        )
        if type(retained) is int:
            with db.begin():
                previous = db.get(Site, retained, populate_existing=True)
                if previous is None or (previous.domain, previous.account_id) != (
                    site.domain,
                    account_id,
                ):
                    raise ImportConflict(
                        f"{site.domain}: the imported site was replaced."
                    )
            if site.domain in approved:
                hosting_tools.release_cpanel_hold(
                    db, agent, database_path, retained, actor, ip
                )
            site_ids[site.domain] = retained
            continue
        hold = site.access.manual_review and site.domain not in approved
        licensing.require_active()
        _log(
            engine,
            job.id,
            lines,
            f"Configuring {site.domain} with PHP {report.php_version}",
        )
        created = sites.create(
            db,
            agent,
            database_path=database_path,
            settings=settings,
            account_id=account_id,
            domain=site.domain,
            aliases=site.aliases,
            php_version=report.php_version,
            user_id=actor,
            ip=ip,
            provision_plan_id=report.plan_id,
            cpanel_import_id=job.id,
        )
        if (
            site.domain in approved
            and (created.site_tools or {}).get("import_hold") is True
        ):
            hosting_tools.release_cpanel_hold(
                db, agent, database_path, created.id, actor, ip
            )
        if hold:
            _log(
                engine,
                job.id,
                lines,
                f"{site.domain}: website access held for Apache review",
            )
        site_ids[site.domain] = created.id
        _checkpoint(
            db,
            job.id,
            site_ids={
                **(saved_sites if isinstance(saved_sites, dict) else {}),
                **site_ids,
            },
        )
    _apply_services(
        db,
        engine,
        agent,
        settings,
        database_path,
        licensing,
        job,
        lines,
        request,
        report,
        digest,
        account_id,
        uid,
        site_ids,
    )
    message = "Import complete."
    if report.databases:
        message += " Set database passwords and update application connections."
    _log(engine, job.id, lines, message)


def _apply_services(
    db: Session,
    engine: Engine,
    agent: AgentClient,
    settings: Settings,
    database_path: Path,
    licensing: LicenseService,
    job: Job,
    lines: list[dict[str, str]],
    request: PreviewRequest,
    report: ImportPreview,
    digest: str,
    account_id: int,
    uid: int,
    site_ids: dict[str, int],
) -> None:
    saved = job.params.get("service_outcomes")
    done = (
        {
            key: cpanel_services.ServiceOutcome.model_validate(value)
            for key, value in saved.items()
        }
        if isinstance(saved, dict)
        else {}
    )

    def record(key: str, outcome: cpanel_services.ServiceOutcome) -> None:
        done[key] = outcome
        _checkpoint(
            db,
            job.id,
            service_outcomes={
                name: item.model_dump(mode="json") for name, item in done.items()
            },
        )
        for message in [*outcome.applied, *outcome.skipped]:
            _log(engine, job.id, lines, message)

    assert report.php_version is not None
    cpanel_services.Import(
        db=db,
        engine=engine,
        agent=agent,
        settings=settings,
        database_path=database_path,
        job_id=job.id,
        account_id=account_id,
        owner_id=report.owner_user_id,
        actor_id=int(str(job.params["user_id"])),
        ip=str(job.params["ip"]),
        username=report.username,
        account_uid=uid,
        archive=request.archive,
        digest=digest,
        site_ids=site_ids,
        require_license=licensing.require_active,
    ).apply(
        report.services,
        report.php_version,
        done,
        record,
        lambda message: _log(engine, job.id, lines, message),
    )


def _result(
    engine: Engine, job_id: int, lines: list[dict[str, str]]
) -> dict[str, object]:
    with Session(engine) as db:
        job = db.get_one(Job, job_id)
        preview = db.get_one(Job, int(str(job.params["preview_id"])))
        report = ImportPreview.model_validate((preview.result or {}).get("report"))
        saved = job.params.get("service_outcomes")
        restored = job.params.get("restored")
        created = job.params.get("site_ids")
        rechecked = job.params.get("skipped_after_recheck")
        applied = (
            ["Home files and document roots published."]
            if job.params.get("files_published") is True
            else []
        )
        if isinstance(restored, list):
            applied.extend(f"{name}: database restored." for name in restored)
        held: list[str] = []
        if isinstance(created, dict):
            for domain, site_id in created.items():
                site = db.get(Site, site_id) if type(site_id) is int else None
                if (
                    site is not None
                    and (site.site_tools or {}).get("import_hold") is True
                ):
                    held.append(
                        f"{domain}: website access is blocked pending Apache review."
                    )
                else:
                    applied.append(f"{domain}: site configured.")
        outcomes = (
            [
                cpanel_services.ServiceOutcome.model_validate(value)
                for value in saved.values()
            ]
            if isinstance(saved, dict)
            else []
        )
    skipped = [*report.unsupported, *held]
    if isinstance(rechecked, list):
        skipped.extend(
            item for item in rechecked if isinstance(item, str) and item not in skipped
        )
    if report.skipped_links:
        skipped.append(f"{report.skipped_links} unsupported file links.")
    return {
        "lines": lines,
        "final_report": FinalReport(
            applied=[
                *applied,
                *(message for item in outcomes for message in item.applied),
            ],
            skipped=[
                *skipped,
                *(message for item in outcomes for message in item.skipped),
            ],
        ).model_dump(mode="json"),
    }


def import_job(
    engine: Engine,
    agent: AgentClient,
    settings: Settings,
    database_path: Path,
    licensing: LicenseService,
    job: Job,
) -> jobs.JobOutcome:
    lines: list[dict[str, str]] = []
    previous = (job.result or {}).get("lines")
    if isinstance(previous, list):
        for line in previous[-200:]:
            if (
                isinstance(line, dict)
                and isinstance(at := line.get("at"), str)
                and isinstance(message := line.get("text"), str)
            ):
                lines.append({"at": at, "text": message})
    try:
        with Session(engine, expire_on_commit=False) as db:
            _import(db, engine, agent, settings, database_path, licensing, job, lines)
    except AgentError as exc:
        return jobs.JobOutcome(_result(engine, job.id, lines), error=exc.message)
    except (
        ImportConflict,
        cpanel_services.ServiceConflict,
        cpanel_intake.IntakeError,
        LicenseRestricted,
        accounts.AccountConflict,
        accounts.AccountNotFound,
        accounts.AccountValidationError,
        databases.DatabaseConflict,
        databases.DatabaseValidationError,
        sites.SiteConflict,
        sites.SiteValidationError,
        sites.SiteNotFound,
    ) as exc:
        return jobs.JobOutcome(_result(engine, job.id, lines), error=str(exc))
    except (ValidationError, KeyError, ValueError):
        return jobs.JobOutcome(
            {"lines": lines}, error="The cPanel import state could not be read."
        )
    return jobs.JobOutcome(_result(engine, job.id, lines))
