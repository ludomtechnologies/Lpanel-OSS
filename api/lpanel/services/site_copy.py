import secrets
from collections.abc import Callable
from pathlib import Path
from time import monotonic_ns
from typing import Annotated, Literal
from unicodedata import category

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    SecretStr,
    ValidationError,
    model_validator,
)
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import BOOT_ID_PATH, AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.models import Account, Database, Job, Plan, Site, User
from lpanel.services import (
    accounts,
    backups,
    client_budgets,
    hosting_tools,
    jobs,
    sites,
)

KIND = "site.copy"
ResourceId = Annotated[int, Field(ge=1, le=2**63 - 1)]
ExactResourceId = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]
Parts = Literal["files", "database", "both"]
Mode = Literal["clone", "staging", "push"]


class CopyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    mode: Mode
    destination_site_id: ResourceId | None = None
    staging_domain: str | None = Field(default=None, min_length=1, max_length=253)
    staging_password: SecretStr | None = Field(
        default=None, min_length=12, max_length=72
    )
    parts: Parts = "both"
    database_ids: list[ResourceId | ExactResourceId] = Field(
        default_factory=list, max_length=8
    )

    @model_validator(mode="after")
    def validate_selection(self) -> "CopyRequest":
        ids = [int(value) for value in self.database_ids]
        if (
            (self.mode == "clone") != (self.destination_site_id is not None)
            or self.mode != "staging"
            and (self.staging_domain or self.staging_password)
            or self.mode == "staging"
            and self.staging_password is None
            or self.mode != "push"
            and (self.parts == "database" or self.parts == "files" and ids)
            or self.mode == "push"
            and self.database_ids
            or len(ids) != len(set(ids))
            or any(value > 2**63 - 1 for value in ids)
        ):
            raise ValueError("Choose valid copy options.")
        return self


class Pair(BaseModel):
    live: ResourceId
    staging: ResourceId


class StagingCopy(BaseModel):
    live_site_id: ResourceId
    databases: list[Pair]
    push_parts: list[Parts] | None = None


class CopyResult(BaseModel):
    state: Literal["installed", "pending", "absent"]
    push_parts: list[Parts] | None = None
    backup: backups.AgentArchive | None = None
    site_tools: hosting_tools.SiteToolsState | None = None


class PlannedDatabase(BaseModel):
    source: ResourceId
    live: ResourceId | None = None
    destination: str | None = None


class CopyJob(BaseModel):
    source_site_id: ResourceId
    site_id: ResourceId
    owner_id: ResourceId
    mode: Mode
    parts: Parts
    request_id: str
    backup_job_id: ResourceId | None = None
    databases: list[PlannedDatabase]
    new_database_ids: list[ResourceId] = Field(default_factory=list)
    dispatch_deadline_ns: int | None = None
    boot_id: str | None = None
    error: str | None = None


def _owned_site(db: Session, site_id: int, owner_id: int) -> tuple[Site, Account]:
    row = db.execute(
        select(Site, Account)
        .join(Account)
        .where(Site.id == site_id, Account.owner_user_id == owner_id)
    ).one_or_none()
    if row is None:
        raise sites.SiteNotFound("Site not found.")
    site, account = row
    accounts.require_available(account)
    if account.status != "active" or site.pending_operation is not None:
        raise sites.SiteConflict("The site is unavailable for copying.")
    return site, account


def _database(db: Session, account_id: int, database_id: int) -> Database:
    database = db.get(Database, database_id)
    if database is None or database.account_id != account_id:
        raise sites.SiteNotFound("Database not found.")
    if database.pending_operation:
        raise sites.SiteConflict(
            "Select databases with no pending changes for the copy."
        )
    return database


def _ensure_idle(db: Session, account_id: int) -> None:
    if (
        db.scalar(
            select(Job.id)
            .where(
                Job.kind.in_((KIND, "appinstall.run")),
                Job.account_id == account_id,
                Job.status.in_(("queued", "running")),
            )
            .limit(1)
        )
        is not None
    ):
        raise sites.SiteConflict(
            "Another site copy or app installation is already in progress."
        )


def _ensure_capacity(db: Session, account: Account, count: int) -> None:
    maximum, used = db.execute(
        select(Plan.max_databases, accounts.resource_count(Database))
        .select_from(Account)
        .join(Plan)
        .where(Account.id == account.id)
    ).one()
    if count and used + count > maximum:
        raise sites.SiteConflict("The account has too few available database slots.")


def _disk_limit(db: Session, account: Account) -> int:
    plan = db.get_one(Plan, account.plan_id)
    return min(plan.disk_mb, account.provisioned_disk_mb or plan.disk_mb) * 2**20


def _association(site: Site) -> StagingCopy | None:
    return StagingCopy.model_validate(site.staging_copy) if site.staging_copy else None


def _staging_destination(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    settings: Settings,
    source_id: int,
    user: User,
    ip: str,
    body: CopyRequest,
    authorize: Callable[[], None],
) -> int:
    if body.staging_password is not None:
        password = body.staging_password.get_secret_value()
        try:
            valid = 12 <= len(password.encode()) <= 72
        except UnicodeEncodeError:
            valid = False
        if not valid or any(category(char) == "Cc" for char in password):
            raise sites.SiteValidationError(
                "Use a staging password of 12–72 UTF-8 bytes without control characters."
            )
    with db.begin():
        source, account = _owned_site(db, source_id, user.id)
        for database_id in body.database_ids:
            _database(db, account.id, int(database_id))
        authorize()
        _ensure_idle(db, account.id)
        _ensure_capacity(db, account, len(body.database_ids))
        if _association(source) is not None:
            raise sites.SiteConflict("Choose a live site to create a staging copy.")
        account_id = account.id
        domain = sites._domain(body.staging_domain or f"staging.{source.domain}")
        if not domain.endswith(f".{source.domain}"):
            raise sites.SiteValidationError("Use a subdomain of the live site.")
        existing = db.scalar(select(Site).where(Site.domain == domain))
        if existing is not None and (
            existing.account_id != account_id
            or existing.pending_operation is not None
            or _association(existing) is not None
        ):
            raise sites.SiteConflict("The staging domain is already in use.")
        destination_id = existing.id if existing is not None else None
        php_version = source.php_version
    created = destination_id is None
    if destination_id is None:
        destination = sites.create(
            db,
            agent,
            database_path=database_path,
            settings=settings,
            account_id=account_id,
            domain=domain,
            aliases=[],
            php_version=php_version,
            user_id=user.id,
            ip=ip,
            owner_user_id=user.id,
            authorize_creation=authorize,
            parent_site_id=source_id,
        )
        destination_id = destination.id
    tools = hosting_tools.site_tools(db, agent, database_path, destination_id, user)
    if not any(rule.path == "/" for rule in tools.protection):
        if not created:
            raise sites.SiteConflict(
                "Choose a new staging subdomain or an empty site with root directory protection."
            )
        hosting_tools.save_site_tools(
            db,
            agent,
            database_path,
            destination_id,
            user,
            hosting_tools.SiteToolsUpdate(
                revision=tools.revision,
                redirects=tools.redirects,
                errors=tools.errors,
                protection=[
                    *(
                        hosting_tools.DirectoryChange(**rule.model_dump())
                        for rule in tools.protection
                    ),
                    hosting_tools.DirectoryChange(
                        path="/", username="staging", password=body.staging_password
                    ),
                ],
            ),
            ip,
            authorize,
        )
    return destination_id


def queue(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    settings: Settings,
    source_id: int,
    user: User,
    ip: str,
    body: CopyRequest,
    authorize: Callable[[], None],
) -> Job:
    destination_id = body.destination_site_id
    if body.mode == "staging":
        destination_id = _staging_destination(
            db, agent, database_path, settings, source_id, user, ip, body, authorize
        )

    with write_transaction(db):
        source, account = _owned_site(db, source_id, user.id)
        staging = _association(source)
        if body.mode == "push":
            if staging is None:
                raise sites.SiteConflict("This site has no linked live site.")
            destination_id = staging.live_site_id
        if destination_id is None or source.id == destination_id:
            raise sites.SiteConflict("Choose a separate destination site.")
        destination, target_account = _owned_site(db, destination_id, user.id)
        if account.id != target_account.id:
            raise sites.SiteNotFound("Site not found.")
        if _association(destination) is not None or (staging and body.mode != "push"):
            raise sites.SiteConflict(
                "Choose an eligible live site or empty destination."
            )
        if body.mode == "staging" and not destination.domain.endswith(
            f".{source.domain}"
        ):
            raise sites.SiteConflict("Use a subdomain of the live site.")
        if body.mode == "push" and not source.domain.endswith(f".{destination.domain}"):
            raise sites.SiteConflict(
                "The staging site is no longer linked to this domain."
            )
        if (
            staging is not None
            and staging.push_parts is not None
            and body.parts not in staging.push_parts
        ):
            raise sites.SiteConflict(
                "This staging copy does not support the selected push mode."
            )
        mapping = (
            [
                PlannedDatabase(source=pair.staging, live=pair.live)
                for pair in staging.databases
            ]
            if staging is not None
            else [
                PlannedDatabase(source=int(database_id))
                for database_id in body.database_ids
            ]
        )
        if body.parts == "database" and not mapping:
            raise sites.SiteConflict("This staging copy has no linked databases.")
        for pair in mapping:
            _database(db, account.id, pair.source)
            if pair.live is not None:
                _database(db, account.id, pair.live)
        authorize()
        _ensure_idle(db, account.id)
        new_count = len(mapping) if body.parts != "files" else 0
        _ensure_capacity(db, account, new_count)
        if new_count:
            client_budgets.reserve(db, account.id, "databases")
        for pair in mapping:
            if body.parts != "files":
                pair.destination = f"{account.username}_{secrets.token_hex(8)}"
        backup_job_id = None
        if body.mode == "push":
            try:
                backup_job_id = backups.queue_backup(
                    db,
                    account,
                    user.id,
                    ip,
                    snapshot_site=destination.domain,
                    site_copy_managed=True,
                ).id
            except backups.BackupConflict as error:
                raise sites.SiteConflict(str(error)) from None
        params = CopyJob(
            source_site_id=source.id,
            site_id=destination.id,
            owner_id=user.id,
            mode=body.mode,
            parts=body.parts,
            databases=mapping,
            backup_job_id=backup_job_id,
            request_id=secrets.token_hex(16),
        )
        return jobs.enqueue(
            db,
            KIND,
            params.model_dump(mode="json"),
            account_id=account.id,
            user_id=user.id,
            ip=ip,
            audit_details={
                "mode": params.mode,
                "parts": params.parts,
                "source": params.source_site_id,
                "destination": params.site_id,
            },
        )


def _dispatch(
    engine: Engine, job_id: int, licensing: LicenseService
) -> dict[str, JsonValue]:
    licensing.require_active()
    with Session(engine) as db, write_transaction(db):
        job = db.get_one(Job, job_id)
        copy = CopyJob.model_validate(job.params)
        source, account = _owned_site(db, copy.source_site_id, copy.owner_id)
        destination, target_account = _owned_site(db, copy.site_id, copy.owner_id)
        owner = db.get(User, copy.owner_id)
        if (
            job.status != "running"
            or account.id != job.account_id
            or account.id != target_account.id
            or owner is None
            or owner.role != "client"
            or owner.status != "active"
        ):
            raise sites.SiteConflict("The sites are unavailable for copying.")
        backup = (
            backups.site_copy_request(db, account, copy.backup_job_id)
            if copy.backup_job_id is not None
            else None
        )
        disk_bytes = _disk_limit(db, account)
        _ensure_capacity(
            db, account, sum(pair.destination is not None for pair in copy.databases)
        )
        database_params: list[JsonValue] = []
        for pair in copy.databases:
            database = _database(db, account.id, pair.source)
            live = (
                _database(db, account.id, pair.live) if pair.live is not None else None
            )
            if live is not None and live.engine != database.engine:
                raise sites.SiteConflict(
                    "The staging and live database engines differ."
                )
            if pair.destination is not None:
                reserved = Database(
                    account_id=account.id,
                    name=pair.destination,
                    db_user=pair.destination,
                    engine=database.engine,
                    pending_operation={
                        "action": "appinstall",
                        "install_id": copy.request_id,
                    },
                )
                db.add(reserved)
                db.flush()
                copy.new_database_ids.append(reserved.id)
            database_params.append(
                {
                    "source": database.name,
                    "source_user": database.db_user,
                    "engine": database.engine,
                    "live": live.name if live else None,
                    "live_user": live.db_user if live else None,
                    "destination": pair.destination,
                }
            )
        copy.dispatch_deadline_ns = monotonic_ns() + 60_000_000_000
        copy.boot_id = BOOT_ID_PATH.read_text().strip()
        job.params = copy.model_dump(mode="json")
        return {
            "user": account.username,
            "source": source.domain,
            "destination": destination.domain,
            "mode": copy.mode,
            "parts": copy.parts,
            "request_id": copy.request_id,
            "dispatch_deadline_ns": copy.dispatch_deadline_ns,
            "disk_bytes": disk_bytes,
            "max_user_connections": db.get_one(
                Plan, account.plan_id
            ).max_db_user_connections,
            "databases": database_params,
            "backup": backup,
        }


def _outcome(
    job_id: int,
    error: str | None = None,
    reply: dict[str, JsonValue] | None = None,
) -> jobs.JobOutcome:
    try:
        result = CopyResult.model_validate(reply) if reply else None
    except ValidationError:
        result = None

    def persist(db: Session) -> bool:
        job = db.get_one(Job, job_id)
        copy = CopyJob.model_validate(job.params)
        if copy.backup_job_id is not None:
            backups.finish_site_copy_backup(
                db, copy.backup_job_id, result.backup if result else None
            )
        reserved = [
            db.get(Database, database_id) for database_id in copy.new_database_ids
        ]
        if any(
            db_row is None
            or db_row.account_id != job.account_id
            or db_row.pending_operation
            != {"action": "appinstall", "install_id": copy.request_id}
            for db_row in reserved
        ):
            return False
        for db_row in reserved:
            assert db_row is not None
            if error:
                db.delete(db_row)
            else:
                db_row.pending_operation = None
        if error:
            return True
        if (
            copy.mode == "clone"
            and result is not None
            and result.site_tools is not None
        ):
            destination = db.get_one(Site, copy.site_id)
            hosting_tools.commit_site_state(destination, result.site_tools)
        if copy.mode == "staging":
            stage = db.get_one(Site, copy.site_id)
            stage.staging_copy = StagingCopy(
                live_site_id=copy.source_site_id,
                push_parts=result.push_parts if result else None,
                databases=[
                    Pair(live=pair.source, staging=database_id)
                    for pair, database_id in zip(
                        copy.databases, copy.new_database_ids, strict=True
                    )
                ],
            ).model_dump(mode="json")
        if copy.mode == "push" and copy.new_database_ids:
            stage = db.get_one(Site, copy.source_site_id)
            link = StagingCopy.model_validate(stage.staging_copy)
            for pair, database_id in zip(
                link.databases, copy.new_database_ids, strict=True
            ):
                pair.live = database_id
            stage.staging_copy = link.model_dump(mode="json")
        return True

    return jobs.JobOutcome(error=error, persist=persist)


async def run_job(
    engine: Engine, agent: AgentClient, licensing: LicenseService, job: Job
) -> jobs.JobOutcome:
    try:
        params = await jobs.run_db_operation(_dispatch, engine, job.id, licensing)
    except (
        LicenseRestricted,
        backups.BackupConflict,
        sites.SiteConflict,
        sites.SiteNotFound,
        accounts.AccountConflict,
    ) as error:
        return _outcome(job.id, str(error))
    try:
        reply = await agent.call(KIND, params)
    except AgentError as error:
        message = (
            error.message
            if error.code in {"conflict", "validation", "not_found"}
            else "The site copy could not be completed."
        )
        if error.before_dispatch:
            return _outcome(job.id, message)
        await jobs.run_db_operation(_record_error, engine, job.id, message)
    else:
        if isinstance(reply, dict) and reply.get("state") == "installed":
            return _outcome(job.id, reply=reply)
    return jobs.JobOutcome(reconcile=True)


def _record_error(engine: Engine, job_id: int, message: str) -> None:
    with Session(engine) as db, write_transaction(db):
        job = db.get_one(Job, job_id)
        job.params = {**job.params, "error": message}


def _recover_target(
    engine: Engine, job_id: int
) -> tuple[CopyJob, dict[str, JsonValue] | None]:
    with Session(engine) as db:
        job = db.get_one(Job, job_id)
        copy = CopyJob.model_validate(job.params)
        account = db.get(Account, job.account_id)
        site = db.get(Site, copy.site_id)
        if account is None or site is None or site.account_id != account.id:
            return copy, None
        return copy, {
            "site_id": {"user": account.username, "domain": site.domain},
            "request_id": copy.request_id,
        }


async def recover(
    engine: Engine, agent: AgentClient, job: Job
) -> jobs.JobOutcome | None:
    copy, params = await jobs.run_db_operation(_recover_target, engine, job.id)
    if copy.dispatch_deadline_ns is None:
        return _outcome(job.id, "The site copy stopped before starting.")
    if (
        copy.boot_id == BOOT_ID_PATH.read_text().strip()
        and monotonic_ns() < copy.dispatch_deadline_ns
    ):
        return None
    if params is None:
        return _outcome(job.id, "The destination site was removed.")
    try:
        status = await agent.call("site.copy_status", params)
    except AgentError:
        return None
    if isinstance(status, dict):
        if status.get("state") == "installed":
            return _outcome(job.id, reply=status)
        if status.get("state") == "absent":
            return _outcome(
                job.id, copy.error or "The site copy did not complete.", status
            )
    return None
