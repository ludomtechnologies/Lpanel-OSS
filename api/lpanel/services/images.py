import asyncio
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.db import write_transaction
from lpanel.models import Job
from lpanel.services import accounts, client_budgets, jobs, runtime, sites, system

KIND = "site.images"


class ImageSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    available: bool
    webp_enabled: bool


class ImageSite(ImageSettings):
    account_uid: int = Field(ge=1000, le=2**32 - 1)


class OptimizeImages(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    dry_run: bool
    webp: bool
    offset: int = Field(0, ge=0, le=2**32 - 1)


class WebpSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool


class ImageSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    dry_run: bool
    examined: int
    optimized: int
    webp: int
    skipped: int
    saved_bytes: int
    webp_bytes: int
    partial: bool
    next_offset: int | None = None
    originals: str | None


class ImageJob(BaseModel):
    job_id: str


class ImageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    site_id: Annotated[int, Field(ge=1)]
    user_id: Annotated[int, Field(ge=1)]
    operation: Literal["optimize", "webp"]
    options: dict[str, JsonValue]


async def status(
    db: Session, agent: AgentClient, database_path: Path, site_id: int, user_id: int
) -> ImageSettings:
    with sites.lock_site(db, database_path, site_id, owner_user_id=user_id):
        with db.begin():
            params, _, _ = runtime.site_params(db, site_id, user_id, active=False)
        state = await system.call_agent(agent, "site.image_settings", ImageSite, params)
        return ImageSettings(available=state.available, webp_enabled=state.webp_enabled)


def queue(
    db: Session,
    site_id: int,
    user_id: int,
    ip: str,
    options: OptimizeImages | WebpSettings,
) -> ImageJob:
    operation: Literal["optimize", "webp"] = (
        "optimize" if isinstance(options, OptimizeImages) else "webp"
    )
    params = ImageRequest(
        site_id=site_id,
        user_id=user_id,
        operation=operation,
        options=options.model_dump(),
    ).model_dump()
    with write_transaction(db):
        _, account_id, _ = runtime.site_params(db, site_id, user_id, active=True)
        pending = db.scalar(
            select(Job)
            .where(
                Job.kind == KIND,
                Job.account_id == account_id,
                Job.status.in_(("queued", "running")),
            )
            .order_by(Job.id)
            .limit(1)
        )
        if pending is not None:
            if pending.params == params:
                return ImageJob(job_id=str(pending.id))
            raise sites.SiteConflict(
                "An image job is already queued for this hosting account."
            )
        client_budgets.reserve(db, account_id, "images")
        job = jobs.enqueue(
            db,
            KIND,
            params,
            account_id=account_id,
            user_id=user_id,
            ip=ip,
            audit_details={
                "kind": KIND,
                "site_id": site_id,
                "operation": operation,
                **options.model_dump(),
            },
        )
        return ImageJob(job_id=str(job.id))


def _dispatch(
    engine: Engine,
    agent: AgentClient,
    database_path: Path,
    job: Job,
    request: ImageRequest,
) -> ImageSummary | ImageSettings:
    with (
        Session(engine) as db,
        sites.lock_site(
            db, database_path, request.site_id, owner_user_id=request.user_id
        ),
    ):
        with db.begin():
            params, account_id, _ = runtime.site_params(
                db, request.site_id, request.user_id, active=True
            )
            if account_id != job.account_id:
                raise sites.SiteNotFound("Site not found.")
        return asyncio.run(_agent_dispatch(agent, params, request))


async def _agent_dispatch(
    agent: AgentClient, params: dict[str, JsonValue], request: ImageRequest
) -> ImageSummary | ImageSettings:
    state = await system.call_agent(agent, "site.image_settings", ImageSite, params)
    params["account_uid"] = state.account_uid
    if request.operation == "optimize":
        options = OptimizeImages.model_validate(request.options)
        return await system.call_agent(
            agent,
            "site.optimize_images",
            ImageSummary,
            {**params, **options.model_dump()},
            response_timeout=125,
        )
    options_webp = WebpSettings.model_validate(request.options)
    return await system.call_agent(
        agent,
        "site.configure_webp",
        ImageSettings,
        {**params, **options_webp.model_dump()},
    )


async def run_job(
    engine: Engine, agent: AgentClient, database_path: Path, job: Job
) -> jobs.JobOutcome:
    try:
        request = ImageRequest.model_validate(job.params)
        result = await jobs.run_db_operation(
            _dispatch, engine, agent, database_path, job, request
        )
    except AgentError as error:
        return jobs.JobOutcome(error=error.message)
    except (
        sites.SiteNotFound,
        sites.SiteConflict,
        accounts.AccountNotFound,
        accounts.AccountConflict,
    ) as error:
        return jobs.JobOutcome(error=str(error))
    except ValidationError:
        return jobs.JobOutcome(error="Invalid image job parameters.")
    return jobs.JobOutcome(result=result.model_dump())
