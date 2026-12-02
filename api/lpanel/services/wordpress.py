import asyncio

from pydantic import JsonValue
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.models import Account, Job, Site
from lpanel.services.jobs import enqueue

UPDATE = "appinstall.update"
SET_SCHEDULE = "appinstall.set_schedule"


class QueueLimitReached(Exception):
    """The client already has an outstanding job of this kind."""


def queue(
    db: Session,
    site_id: int,
    user_id: int,
    ip: str,
    kind: str,
    params: dict[str, object],
    *,
    active: bool = False,
) -> Job | None:
    with db.begin():
        # Acquire the write lock before reading ownership so queue polling
        # cannot make SQLite reject a read-to-write transaction upgrade.
        db.connection(execution_options={"sqlite_begin_immediate": True})
        owner = (
            select(Account.id)
            .join(Site, Site.account_id == Account.id)
            .where(Site.id == site_id, Account.owner_user_id == user_id)
        )
        if active:
            owner = owner.where(Account.status == "active")
        account_id = db.scalar(owner)
        if account_id is None:
            return None

        outstanding = (
            select(Job)
            .join(Account, Account.id == Job.account_id)
            .where(
                Account.owner_user_id == user_id,
                Job.kind == kind,
                Job.status.in_(("queued", "running")),
            )
        )
        same_target = outstanding.where(
            Job.account_id == account_id,
            Job.params["site_id"].as_integer() == site_id,
            Job.params["path"].as_string() == params["path"],
        )
        if kind == SET_SCHEDULE:
            same_target = same_target.where(
                Job.params["schedule"].as_string() == params["schedule"]
            )
        elif kind == UPDATE:
            app = Job.params["app"].as_string()
            recipe = params.get("app")
            same_target = same_target.where(
                app.is_(None) if recipe is None else app == recipe
            )
        duplicate = db.scalar(same_target.order_by(Job.id).limit(1))
        if duplicate is not None:
            return duplicate
        if db.scalar(outstanding.with_only_columns(Job.id).limit(1)) is not None:
            raise QueueLimitReached

        return enqueue(
            db,
            kind,
            {"site_id": site_id, "owner_user_id": user_id, **params},
            account_id=account_id,
            user_id=user_id,
            ip=ip,
        )


def _site_identity(engine: Engine, job: Job) -> dict[str, JsonValue]:
    with Session(engine) as db:
        row = db.execute(
            select(Account.username, Site.domain)
            .join(Site, Site.account_id == Account.id)
            .where(
                Site.id == job.params["site_id"],
                Account.id == job.account_id,
                Account.owner_user_id == job.params["owner_user_id"],
                Account.status == "active",
            )
        ).one_or_none()
    if row is None:
        raise ValueError("Managed app job site is no longer available.")
    return {"user": row.username, "domain": row.domain}


async def run_job(engine: Engine, agent: AgentClient, job: Job) -> dict[str, object]:
    path = job.params["path"]
    if not isinstance(path, str):
        raise TypeError("Invalid managed app job path.")
    params: dict[str, JsonValue] = {
        "site_id": await asyncio.to_thread(_site_identity, engine, job),
        "path": path,
    }
    if job.kind == SET_SCHEDULE:
        schedule = job.params["schedule"]
        if schedule is not None and schedule not in ("daily", "weekly"):
            raise ValueError("Invalid WordPress update schedule.")
        params["schedule"] = schedule if isinstance(schedule, str) else None
    elif job.kind == UPDATE:
        app = job.params.get("app", "wordpress")
        if app not in ("wordpress", "joomla", "laravel"):
            raise ValueError("Invalid managed app update recipe.")
        params["app"] = app
    result = await agent.call(job.kind, params)
    if not isinstance(result, dict):
        raise TypeError("Invalid managed app job response.")
    return dict(result)
