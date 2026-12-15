import asyncio
from pathlib import Path
from re import fullmatch
from typing import Annotated, Literal

from argon2 import PasswordHasher, Type
from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Job, Plan, Site
from lpanel.services import accounts, auth, client_budgets, jobs, sites, system
from lpanel.services.audit import audit

CONFIGURE = "ftp.configure"
PORT = 21
MAX_QUOTA = 1_048_576
MAX_USERNAME = 32
Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,23}$", max_length=24)]
_hash = PasswordHasher(time_cost=5, memory_cost=7168, parallelism=1, type=Type.ID)


class FtpSetting(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    enabled: bool


class FtpStatus(FtpSetting):
    running: bool
    installed: bool


class FtpOverview(FtpStatus):
    login_count: int | None = None
    login_limit: int | None = None


class FtpSettingsView(FtpOverview):
    host: str
    port: int
    passive_ports: str
    pending_job_id: str | None


class FtpJob(BaseModel):
    job_id: str


class FtpLogin(BaseModel):
    name: Name
    username: str
    site: str
    directory: str
    quota_mb: int
    quota_files: int
    sessions: int


class FtpList(BaseModel):
    enabled: bool
    accounts: list[FtpLogin]
    limit: int


class FtpSite(BaseModel):
    id: int
    domain: str


class FtpListView(FtpList):
    host: str
    port: int
    sites: list[FtpSite]
    max_quota_mb: int


class FtpInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    site_id: int = Field(ge=1, le=2**63 - 1)
    password: SecretStr = Field(min_length=16, max_length=128)
    quota_mb: int = Field(ge=1, le=MAX_QUOTA)
    quota_files: int = Field(ge=1, le=100_000)
    sessions: int = Field(ge=1, le=4)

    @field_validator("password")
    @classmethod
    def valid_password(cls, password: SecretStr) -> SecretStr:
        if fullmatch(r"[!-~]{16,128}", password.get_secret_value()) is None:
            raise ValueError("Use 16–128 printable ASCII characters without spaces.")
        return password


class FtpCreate(FtpInput):
    name: Name


def pending_job(db: Session) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == CONFIGURE, Job.status.in_(("queued", "running")))
        .order_by(Job.id)
        .limit(1)
    )


def enqueue(db: Session, data: FtpSetting, actor: int, ip: str) -> FtpJob:
    with write_transaction(db):
        pending = pending_job(db)
        params: dict[str, object] = {"enabled": data.enabled}
        if pending is not None:
            if pending.params == params:
                return FtpJob(job_id=str(pending.id))
            raise AgentConflictError("An FTPS component change is already pending.")
        job = jobs.enqueue(
            db, CONFIGURE, params, user_id=actor, ip=ip, audit_details=params
        )
        return FtpJob(job_id=str(job.id))


async def run_job(agent: AgentClient, job: Job) -> jobs.JobOutcome:
    data = FtpSetting.model_validate(job.params)
    try:
        result = await system.call_agent(
            agent,
            CONFIGURE,
            FtpStatus,
            {"action": "configure", "enabled": data.enabled},
        )
    except AgentError as error:
        return jobs.JobOutcome(error=str(error))
    return jobs.JobOutcome(result=result.model_dump())


def _quota(db: Session, plan_id: int) -> int:
    plan = db.get(Plan, plan_id)
    if plan is None:
        raise accounts.AccountConflict("Hosting plan is unavailable.")
    return min(plan.disk_mb, MAX_QUOTA)


def list_logins(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    actor: int,
    host: str,
) -> FtpListView:
    with accounts.lock_existing(db, database_path, account_id, owner_user_id=actor):
        with db.begin():
            account = accounts.get(db, account_id, owner_user_id=actor)
            accounts.require_available(account)
            username, maximum = account.username, _quota(db, account.plan_id)
            owned = [
                FtpSite(id=site.id, domain=site.domain)
                for site in db.scalars(
                    select(Site)
                    .where(
                        Site.account_id == account_id, Site.pending_operation.is_(None)
                    )
                    .order_by(Site.domain)
                )
            ]
        result = asyncio.run(
            system.call_agent(
                agent, "ftp.manage", FtpList, {"action": "list", "user": username}
            )
        )
    return FtpListView(
        **result.model_dump(), host=host, port=PORT, sites=owned, max_quota_mb=maximum
    )


def mutate(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    actor: int,
    ip: str,
    action: Literal["create", "update", "delete"],
    name: str,
    data: FtpInput | None = None,
) -> FtpLogin | None:
    with accounts.lock_existing(db, database_path, account_id, owner_user_id=actor):
        with write_transaction(db):
            account = accounts.get(db, account_id, owner_user_id=actor)
            accounts.require_available(account)
            params: dict[str, JsonValue] = {"user": account.username, "name": name}
            if data is None:
                params["action"] = "delete"
            else:
                prefix_length = len(account.username) + 1
                if action == "create" and prefix_length + len(name) > MAX_USERNAME:
                    raise accounts.AccountValidationError(
                        f"The combined FTP username must be at most {MAX_USERNAME} characters, including the account name and dot."
                    )
                if account.status != "active":
                    raise accounts.AccountConflict("Hosting account is suspended.")
                site = db.scalar(
                    select(Site).where(
                        Site.id == data.site_id, Site.account_id == account.id
                    )
                )
                if site is None:
                    raise sites.SiteNotFound("Site not found.")
                if site.pending_operation is not None:
                    raise sites.SiteConflict("A site change is in progress.")
                if data.quota_mb > _quota(db, account.plan_id):
                    raise accounts.AccountValidationError(
                        "The FTP quota exceeds the hosting plan disk limit."
                    )
                params.update(
                    action="save",
                    create=action == "create",
                    site=site.domain,
                    quota_mb=data.quota_mb,
                    quota_files=data.quota_files,
                    sessions=data.sessions,
                )
            client_budgets.reserve(db, account_id, "ftp")
            audit(
                db,
                f"ftp.{action}_requested",
                f"account:{account_id}",
                user_id=actor,
                ip=ip,
                details={"login": name},
            )
        if data is not None:
            with auth.password_hash_slot():
                params["hash"] = _hash.hash(data.password.get_secret_value())
            result = asyncio.run(
                system.call_agent(agent, "ftp.manage", FtpLogin, params)
            )
        else:
            if asyncio.run(agent.call("ftp.manage", params)) is not None:
                raise AgentProtocolError(
                    "The agent did not confirm removal of the FTP login."
                )
            result = None
        with write_transaction(db):
            audit(
                db,
                f"ftp.{action}",
                f"account:{account_id}",
                user_id=actor,
                ip=ip,
                details={"login": name},
            )
    return result
