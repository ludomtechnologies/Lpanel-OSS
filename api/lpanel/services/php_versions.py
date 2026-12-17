import asyncio
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    TypeAdapter,
    ValidationError,
)
from sqlalchemy import Engine, or_, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Job, Site
from lpanel.services import hosted_config, jobs, system
from lpanel.services.audit import audit

MANAGE = "php.manage"
_PACKAGE_TIMEOUT = 610.0
PhpVersion = Annotated[str, Field(max_length=7, pattern=r"^[0-9]+\.[0-9]+$")]


class SitePhpVersions(BaseModel):
    versions: list[str]
    default_version: str | None


class PhpVersionOffer(BaseModel):
    version: PhpVersion
    installed: bool
    distribution: bool
    third_party: bool


class PhpVersionCatalog(BaseModel):
    os: str | None
    default_version: PhpVersion | None
    third_party_enabled: bool
    third_party_name: str | None = None
    third_party_needs_update: bool = False
    versions: list[PhpVersionOffer]


class PhpVersionsView(PhpVersionCatalog):
    pending_job_id: str | None


class PhpRepositoryChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["enable_source"]


ConfirmationDigest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class PhpInstallChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["install"]
    version: PhpVersion
    confirmation_digest: ConfirmationDigest | None = None


class PhpVersionChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["remove", "set_default"]
    version: PhpVersion


PhpChange = PhpRepositoryChange | PhpInstallChange | PhpVersionChange


class PhpChangeRequest(BaseModel):
    change: Annotated[PhpChange, Field(discriminator="action")]


class PhpChangeAccepted(BaseModel):
    job_id: str


class Applied(BaseModel):
    applied: Literal[True]


class LibraryChange(BaseModel):
    name: str
    architecture: str
    current_version: str | None
    new_version: str


class NeedsConfirmation(BaseModel):
    status: Literal["needs_confirmation"]
    version: PhpVersion
    packages: Annotated[list[LibraryChange], Field(max_length=128)]
    digest: ConfirmationDigest


_INSTALL_RESULT = TypeAdapter(Applied | NeedsConfirmation)


async def site_versions(agent: AgentClient) -> SitePhpVersions:
    info = await system.call_agent(agent, "system.info", system.SystemInfo)
    return SitePhpVersions(
        versions=info.php_versions or [], default_version=info.php_default
    )


def pending_job(db: Session) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == MANAGE, Job.status.in_(("queued", "running")))
        .order_by(Job.id)
        .limit(1)
    )


def enqueue(
    db: Session,
    change: PhpChange,
    actor: int,
    ip: str,
) -> str:
    with write_transaction(db):
        pending = pending_job(db)
        params = change.model_dump(exclude_none=True)
        if pending is not None:
            if pending.params == params:
                return str(pending.id)
            raise AgentConflictError("A PHP version change is already pending.")
        confirmation = None
        if (
            isinstance(change, PhpInstallChange)
            and change.confirmation_digest is not None
        ):
            confirmation = _recorded_confirmation(
                db, change.version, change.confirmation_digest
            )
            if confirmation is None:
                raise AgentConflictError(
                    "This PHP confirmation is unavailable. Start the installation again to review the current plan."
                )
        job = jobs.enqueue(
            db, MANAGE, params, user_id=actor, ip=ip, audit_details=params
        )
        if confirmation is not None and confirmation.packages:
            audit(
                db,
                "php.confirm_library_upgrades",
                f"job:{job.id}",
                user_id=actor,
                ip=ip,
                details=confirmation.model_dump(exclude={"status"}),
            )
        return str(job.id)


def _recorded_confirmation(
    db: Session, version: str, digest: str
) -> NeedsConfirmation | None:
    result = db.scalar(
        select(Job.result)
        .where(
            Job.kind == MANAGE,
            Job.status == "ok",
            Job.result["status"].as_string() == "needs_confirmation",
            Job.result["version"].as_string() == version,
            Job.result["digest"].as_string() == digest,
        )
        .order_by(Job.id.desc())
        .limit(1)
    )
    if result is None:
        return None
    try:
        return NeedsConfirmation.model_validate(result)
    except ValidationError:
        return None


async def _install(
    agent: AgentClient, change: PhpInstallChange, job_id: int
) -> Applied | NeedsConfirmation:
    params: dict[str, JsonValue] = {"version": change.version}
    if change.confirmation_digest is not None:
        params["confirmation_digest"] = change.confirmation_digest
    result = await agent.call("php.install", params, package_job_id=job_id)
    try:
        parsed = _INSTALL_RESULT.validate_python(result)
    except ValidationError:
        raise AgentProtocolError("Invalid response from php.install.") from None
    if isinstance(parsed, NeedsConfirmation) and parsed.version != change.version:
        raise AgentProtocolError("Invalid PHP install confirmation version.")
    return parsed


async def run_job(
    agent: AgentClient, engine: Engine, database_path: Path, job: Job
) -> jobs.JobOutcome:
    try:
        change = PhpChangeRequest.model_validate({"change": job.params}).change
    except ValidationError:
        return jobs.JobOutcome(error="Invalid PHP version job parameters.")
    try:
        result: Applied | NeedsConfirmation
        if isinstance(change, PhpInstallChange):
            result = await _install(agent, change, job.id)
        elif isinstance(change, PhpVersionChange) and change.action == "remove":
            result = await jobs.run_db_operation(
                _remove, agent, engine, database_path, change.version, job.id
            )
        else:
            params: dict[str, JsonValue] = (
                {"version": change.version}
                if isinstance(change, PhpVersionChange)
                else {}
            )
            result = await system.call_agent(
                agent, f"php.{change.action}", Applied, params, package_job_id=job.id
            )
    except AgentError as error:
        return jobs.JobOutcome(error=error.message)
    return jobs.JobOutcome(result=result.model_dump())


def _remove(
    agent: AgentClient, engine: Engine, database_path: Path, version: str, job_id: int
) -> Applied:
    with (
        Session(engine) as db,
        hosted_config.lock(db, database_path, rebuild=True),
    ):
        with db.begin():
            used = db.scalar(
                select(Site.id)
                .where(
                    or_(
                        Site.php_version == version,
                        Site.pending_operation["php"].as_string() == version,
                    )
                )
                .limit(1)
            )
        if used is not None:
            raise AgentConflictError(
                "This PHP version is used by a site or a pending PHP change."
            )
        with hosted_config.dispatch(db, _PACKAGE_TIMEOUT):
            return asyncio.run(
                system.call_agent(
                    agent,
                    "php.remove",
                    Applied,
                    {"version": version},
                    package_job_id=job_id,
                )
            )
