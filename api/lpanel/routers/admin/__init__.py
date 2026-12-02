from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Select, select
from sqlalchemy.orm import InstrumentedAttribute

from lpanel.models import AuditLog, Job, User
from lpanel.routers.admin import (
    accounts,
    databases,
    license,
    orders,
    plans,
    settings,
    sites,
    system,
    tools,
)
from lpanel.routers.admin.pagination import BeforeId, HasId, Page, page_rows
from lpanel.routers.auth import UserView
from lpanel.routers.dependencies import Db, require_admin
from lpanel.routers.jobs import JobId, JobView
from lpanel.services.jobs import find_job

router = APIRouter(
    prefix="/api/admin", tags=["admin"], dependencies=[Depends(require_admin)]
)
router.include_router(accounts.router)
router.include_router(databases.router)
router.include_router(orders.router)
router.include_router(plans.router)
router.include_router(sites.router)
router.include_router(system.router)
router.include_router(license.router)
router.include_router(settings.router)
router.include_router(tools.router)


class ClientView(UserView):
    status: Literal["active", "disabled"]
    created_at: datetime


class AuditEntry(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None
    action: str
    target: str
    ip: str | None
    created_at: datetime


class JobSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str = Field(coerce_numbers_to_str=True)
    kind: str
    status: Literal["queued", "running", "ok", "failed"]
    created_at: datetime
    finished_at: datetime | None


def page[T: BaseModel, Row: HasId](
    db: Db,
    query: Select[tuple[Row]],
    id_column: InstrumentedAttribute[int],
    before_id: str | None,
    view: type[T],
) -> Page[T]:
    rows, cursor = page_rows(db, query, id_column, before_id)
    return Page[T](
        items=[view.model_validate(row) for row in rows],
        next_cursor=cursor,
    )


@router.get("/me")
def me(user: Annotated[User, Depends(require_admin)]) -> UserView:
    return UserView.model_validate(user)


@router.get("/clients")
def clients(db: Db, before_id: BeforeId | None = None) -> Page[ClientView]:
    return page(
        db,
        select(User).where(User.role == "client"),
        User.id,
        before_id,
        ClientView,
    )


@router.get("/audit-log")
def audit_log(db: Db, before_id: BeforeId | None = None) -> Page[AuditEntry]:
    return page(db, select(AuditLog), AuditLog.id, before_id, AuditEntry)


@router.get("/jobs")
def jobs(db: Db, before_id: BeforeId | None = None) -> Page[JobSummary]:
    return page(db, select(Job), Job.id, before_id, JobSummary)


@router.get("/jobs/{id}")
def get_job(id: JobId, db: Db) -> JobView:
    job = find_job(db, id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return JobView.model_validate(job)
