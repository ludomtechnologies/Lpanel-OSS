from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.models import Job
from lpanel.services import jobs, system

ENABLE = "postgresql.enable"
# The agent allows ten minutes for installation and two for recovery.
_SETUP_REPLY_TIMEOUT = 730.0


class PostgresqlStatus(BaseModel):
    enabled: bool
    socket: str
    port: int


class PostgresqlAdminStatus(PostgresqlStatus):
    pending_job_id: str | None


class PostgresqlEnableAccepted(BaseModel):
    job_id: str


async def status(agent: AgentClient) -> PostgresqlStatus:
    return await system.call_agent(agent, "postgresql.status", PostgresqlStatus)


def pending_job(db: Session) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == ENABLE, Job.status.in_(("queued", "running")))
        .order_by(Job.id)
        .limit(1)
    )


def enqueue(db: Session, actor: int, ip: str) -> str:
    with write_transaction(db):
        existing = pending_job(db)
        if existing is not None:
            return str(existing.id)
        job = jobs.enqueue(
            db, ENABLE, {}, user_id=actor, ip=ip, audit_details={"action": ENABLE}
        )
        return str(job.id)


async def run_job(
    agent: AgentClient, licensing: LicenseService, job: Job
) -> jobs.JobOutcome:
    if job.params:
        return jobs.JobOutcome(error="Invalid PostgreSQL enable parameters.")
    try:
        licensing.require_active()
        result = await system.call_agent(
            agent, ENABLE, PostgresqlStatus, response_timeout=_SETUP_REPLY_TIMEOUT
        )
    except (AgentError, LicenseRestricted) as error:
        return jobs.JobOutcome(error=str(error))
    if not result.enabled:
        return jobs.JobOutcome(
            error="The agent did not confirm that PostgreSQL is enabled."
        )
    return jobs.JobOutcome(result=result.model_dump())
