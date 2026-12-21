import asyncio
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic_ns
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    TypeAdapter,
    ValidationError,
)
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConnectionError,
    AgentError,
    AgentNotFoundError,
    AgentTimeoutError,
)
from lpanel.db import write_transaction
from lpanel.models import Job, Plan
from lpanel.services import (
    accounts,
    client_budgets,
    hosted_config,
    jobs,
    runtime,
    sites,
    system,
)
from lpanel.services.audit import audit
from lpanel.services.plans import RuntimeLimits

INSTALL = "runtime.install"
BUILD = "runtime.build"
PendingStatuses = ("queued", "running")
APP_ID = r"^[0-9a-f]{32}$"
VERSION = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
BuildAction = Literal["dependencies", "build"]


class Accepted(BaseModel):
    job_id: str


class InstallNode(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["node_install"]
    major: runtime.NodeLine


class RemoveNode(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["node_remove"]
    version: str = Field(pattern=VERSION, max_length=24)


class InstallRedis(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["redis_install"]


class InstallPortNetwork(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["network_install"]


class InstallImageTools(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["image_install"]


RuntimeChange = Annotated[
    InstallNode | RemoveNode | InstallRedis | InstallPortNetwork | InstallImageTools,
    Field(discriminator="action"),
]
change_adapter = TypeAdapter(RuntimeChange)


class Applied(BaseModel):
    applied: Literal[True]


class BuildRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    operation: BuildAction


class BuildParams(BuildRequest):
    site_id: int
    user_id: int
    app_id: str = Field(pattern=APP_ID)
    token: str = Field(pattern=APP_ID)
    cancel: bool = False


class BuildProgress(BaseModel):
    status: Literal["running", "ok", "failed", "cancelled"]
    phase: BuildAction
    lines: list[Annotated[str, Field(max_length=768)]] = Field(max_length=80)


class DetectedFramework(BaseModel):
    framework: Literal["express", "next", "nuxt", "unknown"]


def pending_install(db: Session) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == INSTALL, Job.status.in_(PendingStatuses))
        .order_by(Job.id)
        .limit(1)
    )


def enqueue_install(
    db: Session, data: RuntimeChange, admin_id: int, ip: str
) -> Accepted:
    params = data.model_dump()
    with write_transaction(db):
        pending = pending_install(db)
        if pending is not None:
            if pending.params != params:
                raise sites.SiteConflict(
                    "A runtime installation or removal is already in progress."
                )
            return Accepted(job_id=str(pending.id))
        job = jobs.enqueue(
            db, INSTALL, params, user_id=admin_id, ip=ip, audit_details=params
        )
        return Accepted(job_id=str(job.id))


class InstallProgress(BaseModel):
    phase: (
        Literal[
            "resolve",
            "signature",
            "download",
            "checksum",
            "extract",
            "publish",
            "remove",
            "apt_plan",
            "apt_install",
            "network_install",
            "redis_verify",
            "image_install",
        ]
        | None
    )


async def install(engine: Engine, agent: AgentClient, job: Job) -> jobs.JobOutcome:
    try:
        change = change_adapter.validate_python(job.params)
    except ValidationError:
        return jobs.JobOutcome(error="Invalid runtime installation parameters.")
    task = asyncio.create_task(
        system.call_agent(
            agent,
            "runtime.manage",
            Applied,
            change.model_dump(),
            response_timeout=610,
            package_job_id=job.id,
        )
    )
    phases: list[str] = []
    try:
        while not task.done():
            done, _ = await asyncio.wait([task], timeout=1)
            if done:
                break
            try:
                progress = await system.call_agent(
                    agent,
                    "runtime.manage",
                    InstallProgress,
                    {"action": "install_progress"},
                    response_timeout=3,
                )
            except AgentError:
                continue
            if progress.phase is not None and progress.phase not in phases:
                phases.append(progress.phase)
                await jobs.run_db_operation(
                    jobs.save_progress, engine, job.id, {"phases": phases.copy()}
                )
        await task
    except AgentError as error:
        return jobs.JobOutcome(result={"phases": phases}, error=error.message)
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    return jobs.JobOutcome(result={"phases": phases})


def status(db: Session, agent: AgentClient) -> runtime.AppRuntimeStatus:
    inventory = runtime.call(
        agent, {"action": "inventory"}, TypeAdapter(runtime.AdminInventory)
    )
    with db.begin():
        settings = runtime.allowed(db, None)
        pending = pending_install(db)
        return runtime.AppRuntimeStatus(
            node_enabled=settings.node_enabled,
            python_enabled=settings.python_enabled,
            redis_enabled=runtime.redis_enabled(db),
            pending_job_id=str(pending.id) if pending is not None else None,
            inventory=inventory,
        )


def detect(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    user_id: int,
    name: str,
) -> DetectedFramework:
    with sites.lock_site(db, database_path, site_id, owner_user_id=user_id):
        with write_transaction(db):
            params, account_id, plan_id = runtime.site_params(
                db, site_id, user_id, active=True
            )
            if not runtime.allowed(db, db.get_one(Plan, plan_id)).node_enabled:
                raise sites.SiteConflict(
                    "Node.js apps are disabled for this hosting account."
                )
            client_budgets.reserve(db, account_id, "runtime")
        return runtime.call(
            agent,
            {**params, "action": "detect", "name": name},
            TypeAdapter(DetectedFramework),
        )


def enqueue_build(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    user_id: int,
    app_id: str,
    operation: BuildAction,
    ip: str,
) -> Accepted:
    with sites.lock_site(db, database_path, site_id, owner_user_id=user_id):
        with write_transaction(db):
            target, account_id, plan_id = runtime.site_params(
                db, site_id, user_id, active=True
            )
            client_budgets.reserve(db, account_id, "runtime")
        app = runtime.call(
            agent,
            {**target, "action": "details", "id": app_id},
            TypeAdapter(runtime.AppView),
        )
        with write_transaction(db):
            access = runtime.allowed(db, db.get_one(Plan, plan_id))
            if (
                app.kind == "node"
                and not access.node_enabled
                or app.kind == "python"
                and not access.python_enabled
            ):
                raise sites.SiteConflict(
                    "This app runtime is disabled for this hosting account."
                )
            if app.kind == "python" and operation == "build":
                raise sites.SiteValidationError(
                    "Python apps do not use a Node.js build command."
                )
            pending = db.scalar(
                select(Job)
                .where(
                    Job.kind == BUILD,
                    Job.account_id == account_id,
                    Job.status.in_(PendingStatuses),
                    Job.params["app_id"].as_string() == app_id,
                )
                .order_by(Job.id)
                .limit(1)
            )
            if pending is not None:
                if pending.params.get("operation") != operation:
                    raise sites.SiteConflict("This app already has a job in progress.")
                return Accepted(job_id=str(pending.id))
            params = BuildParams(
                site_id=site_id,
                user_id=user_id,
                app_id=app_id,
                token=uuid4().hex,
                operation=operation,
            )
            job = jobs.enqueue(
                db,
                BUILD,
                params.model_dump(),
                account_id=account_id,
                user_id=user_id,
                ip=ip,
                audit_details={
                    "site_id": site_id,
                    "app_id": app_id,
                    "operation": operation,
                },
            )
            return Accepted(job_id=str(job.id))


def cancel_build(db: Session, job_id: int, user_id: int, ip: str) -> None:
    with write_transaction(db):
        job = jobs.find_job(db, job_id, owner_user_id=user_id)
        if job is None or job.kind != BUILD:
            raise sites.SiteNotFound("App job not found.")
        if job.status in PendingStatuses and not job.params.get("cancel"):
            job.params = {**job.params, "cancel": True}
            if job.status == "queued":
                job.status = "failed"
                job.result = {
                    "status": "cancelled",
                    "phase": job.params["operation"],
                    "lines": [],
                }
                job.error = "The app job was cancelled."
                job.finished_at = datetime.now(UTC).replace(tzinfo=None)
            audit(
                db,
                "runtime.build_cancel_requested",
                f"job:{job.id}",
                user_id=user_id,
                ip=ip,
            )


def _step(
    engine: Engine, agent: AgentClient, path: Path, job: Job, *, start: bool
) -> BuildProgress:
    params = BuildParams.model_validate(job.params)
    with (
        Session(engine) as db,
        sites.lock_site(db, path, params.site_id, owner_user_id=params.user_id),
    ):
        with db.begin():
            current = db.get_one(Job, job.id)
            cancel = current.params.get("cancel") is True
            target, account_id, plan_id = runtime.site_params(
                db, params.site_id, params.user_id, active=start and not cancel
            )
            if account_id != job.account_id:
                raise sites.SiteNotFound("App job not found.")
            plan = db.get_one(Plan, plan_id)
            limits = (
                RuntimeLimits.model_validate(plan.runtime_limits)
                if plan.runtime_limits
                else runtime.DEFAULT_LIMITS
            )
            access = runtime.allowed(db, plan)
        request: dict[str, JsonValue] = {
            **target,
            "id": params.app_id,
            "job": params.token,
        }
        if start and not cancel:
            app = runtime.call(
                agent,
                {**target, "action": "details", "id": params.app_id},
                TypeAdapter(runtime.AppView),
            )
            if (
                app.kind == "node"
                and not access.node_enabled
                or app.kind == "python"
                and not access.python_enabled
            ):
                raise sites.SiteConflict(
                    "This app runtime is disabled for this hosting account."
                )
            request.update(
                action="build_start",
                operation=params.operation,
                limits=limits.model_dump(exclude={"build_minutes"}),
                minutes=limits.build_minutes,
                dispatch_deadline_ns=monotonic_ns() + 15_000_000_000,
            )
        else:
            request["action"] = "build_cancel" if cancel else "build_status"
        try:
            progress = runtime.call(
                agent, request, TypeAdapter(BuildProgress), response_timeout=18
            )
        except AgentNotFoundError:
            if cancel:
                return BuildProgress(
                    status="cancelled", phase=params.operation, lines=[]
                )
            raise
        if progress.status == "running":
            with write_transaction(db):
                current = db.get_one(Job, job.id)
                current.result = progress.model_dump()
        return progress


async def build(
    engine: Engine, agent: AgentClient, path: Path, job: Job, *, recover: bool = False
) -> jobs.JobOutcome:
    deadline = asyncio.get_running_loop().time() + (30 * 60 + 150)
    start = not recover
    try:
        while True:
            try:
                progress = await jobs.run_db_operation(
                    _step, engine, agent, path, job, start=start
                )
            except (
                AgentConnectionError,
                AgentTimeoutError,
                hosted_config.HostedConfigConflict,
                accounts.AccountConflict,
            ):
                if asyncio.get_running_loop().time() >= deadline:
                    return jobs.JobOutcome(
                        error="Could not confirm that the app job finished."
                    )
            else:
                if progress.status != "running":
                    break
                start = False
            await asyncio.sleep(1)
    except (
        AgentError,
        accounts.AccountNotFound,
        sites.SiteConflict,
        sites.SiteNotFound,
    ) as error:
        return jobs.JobOutcome(
            error=error.message if isinstance(error, AgentError) else str(error)
        )
    except ValidationError:
        return jobs.JobOutcome(error="Invalid app job parameters.")
    failure = {
        "failed": "The command failed. Review the build output and try again.",
        "cancelled": "The app job was cancelled.",
    }
    return jobs.JobOutcome(
        result=progress.model_dump(), error=failure.get(progress.status)
    )
