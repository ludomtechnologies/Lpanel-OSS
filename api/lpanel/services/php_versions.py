import asyncio
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import Engine, or_, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentError
from lpanel.db import write_transaction
from lpanel.models import Job, Site
from lpanel.services import hosted_config, jobs, system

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
    unavailable_reason: str | None = None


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


class PhpVersionChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["install", "remove", "set_default"]
    version: PhpVersion


class PhpChangeRequest(BaseModel):
    change: Annotated[
        PhpRepositoryChange | PhpVersionChange, Field(discriminator="action")
    ]


class PhpChangeAccepted(BaseModel):
    job_id: str


class Applied(BaseModel):
    applied: Literal[True]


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
    change: PhpRepositoryChange | PhpVersionChange,
    actor: int,
    ip: str,
) -> str:
    with write_transaction(db):
        pending = pending_job(db)
        params = change.model_dump()
        if pending is not None:
            if pending.params == params:
                return str(pending.id)
            raise AgentConflictError("A PHP version change is already pending.")
        return str(
            jobs.enqueue(
                db, MANAGE, params, user_id=actor, ip=ip, audit_details=params
            ).id
        )


async def run_job(
    agent: AgentClient, engine: Engine, database_path: Path, job: Job
) -> jobs.JobOutcome:
    try:
        change = PhpChangeRequest.model_validate({"change": job.params}).change
    except ValidationError:
        return jobs.JobOutcome(error="Invalid PHP version job parameters.")
    try:
        if isinstance(change, PhpVersionChange) and change.action == "remove":
            result = await jobs.run_db_operation(
                _remove, agent, engine, database_path, change.version
            )
        else:
            params: dict[str, JsonValue] = (
                {"version": change.version}
                if isinstance(change, PhpVersionChange)
                else {}
            )
            result = await system.call_agent(
                agent, f"php.{change.action}", Applied, params
            )
    except AgentError as error:
        return jobs.JobOutcome(error=error.message)
    return jobs.JobOutcome(result=result.model_dump())


def _remove(
    agent: AgentClient, engine: Engine, database_path: Path, version: str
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
                system.call_agent(agent, "php.remove", Applied, {"version": version})
            )
