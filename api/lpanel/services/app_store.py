from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConnectionError,
    AgentError,
    AgentProtocolError,
    AgentTimeoutError,
)
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Job
from lpanel.services import app_store_domains, jobs, sites, system

KIND = app_store_domains.KIND
OP = "app_store.manage"
App = Literal["n8n", "ghost", "uptime-kuma"]


class AppStoreEnable(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["enable"]


class AppStoreInstall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["install"]
    app: App
    domain: str = Field(min_length=1, max_length=253)
    volume_mib: int = Field(default=1024, ge=128, le=16_384)


class AppStoreAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["start", "stop", "update", "backup", "remove", "publish"]
    app: App


AppStoreChange = Annotated[
    AppStoreEnable | AppStoreInstall | AppStoreAction, Field(discriminator="action")
]

change_adapter = TypeAdapter(AppStoreChange)


class AppStoreDeployment(BaseModel):
    domain: str
    image: str
    running: bool
    active: bool
    expires_at: int
    setup_required: bool
    volume_mib: int


class AppStoreEntry(BaseModel):
    app: App
    name: str
    version: str
    image: str
    installed: AppStoreDeployment | None
    backup: bool
    logs_available: bool


class AppStoreStatus(BaseModel):
    enabled: bool
    entries: list[AppStoreEntry]
    pending_job_id: str | None = None


class AppStoreAccepted(BaseModel):
    job_id: str


class AppStoreLogs(BaseModel):
    text: str


class AppStoreSetup(BaseModel):
    username: str
    password: str


class Applied(BaseModel):
    applied: Literal[True]


class _PublishedDomain(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str | None


def pending(db: Session) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == KIND, Job.status.in_(("queued", "running")))
        .order_by(Job.id)
        .limit(1)
    )


def enqueue(
    db: Session, data: AppStoreChange, settings: Settings, user_id: int, ip: str
) -> AppStoreAccepted:
    params = data.model_dump()
    with write_transaction(db):
        if isinstance(data, AppStoreInstall):
            params["domain"] = sites.check_app_store_domain_available(
                db, user_id, data.domain, data.app, settings
            )
        current = pending(db)
        if current is not None:
            if current.params == params:
                return AppStoreAccepted(job_id=str(current.id))
            raise sites.SiteConflict("An app store change is already in progress.")
        job = jobs.enqueue(
            db, KIND, params, user_id=user_id, ip=ip, audit_details=params
        )
        return AppStoreAccepted(job_id=str(job.id))


async def run_job(agent: AgentClient, job: Job) -> jobs.JobOutcome:
    try:
        change = change_adapter.validate_python(job.params)
    except ValidationError:
        return jobs.JobOutcome(error="Invalid app store job parameters.")
    try:
        await system.call_agent(
            agent, OP, Applied, change.model_dump(mode="json"), response_timeout=905
        )
    except (AgentConnectionError, AgentProtocolError, AgentTimeoutError) as error:
        return jobs.JobOutcome(error=error.message)
    except AgentError as error:
        if isinstance(change, AppStoreInstall) and await _domain_unused(agent, change):
            return jobs.JobOutcome(result={"domain_unused": True}, error=error.message)
        return jobs.JobOutcome(error=error.message)
    return jobs.JobOutcome(result={"applied": True})


async def _domain_unused(agent: AgentClient, change: AppStoreInstall) -> bool:
    try:
        published = await system.call_agent(
            agent, OP, _PublishedDomain, {"action": "deployment", "app": change.app}
        )
    except AgentError:
        return False
    return published.domain != change.domain
