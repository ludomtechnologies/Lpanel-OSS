from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Select, select
from sqlalchemy.orm import DeclarativeBase, InstrumentedAttribute
from starlette.concurrency import run_in_threadpool

from lpanel.license.service import LicenseStatus
from lpanel.models import AuditLog, Job, User
from lpanel.routers.admin import accounts, databases, orders, plans, sites, system
from lpanel.routers.auth import UserView
from lpanel.routers.dependencies import Db, client_ip, get_license, require_admin
from lpanel.routers.jobs import JobId, JobView
from lpanel.services.audit import audit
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

Offset = Annotated[int, Query(ge=0, le=2**53 - 1)]
Before = Annotated[int, Query(ge=1, le=2**63 - 1)]
PAGE_SIZE = 50


class Page[T: BaseModel](BaseModel):
    items: list[T]
    next_offset: int | None
    next_cursor: str | None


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


def page[T: BaseModel, Row: DeclarativeBase](
    db: Db,
    query: Select[tuple[Row]],
    id_column: InstrumentedAttribute[int],
    view: type[T],
    offset: int,
    before: int | None,
) -> Page[T]:
    if before is not None:
        query = query.where(id_column < before)
    rows = db.execute(
        query.add_columns(id_column)
        .order_by(id_column.desc())
        .offset(offset)
        .limit(PAGE_SIZE + 1)
    ).all()
    has_next = len(rows) > PAGE_SIZE
    return Page[T](
        items=[view.model_validate(row) for row, _ in rows[:PAGE_SIZE]],
        next_offset=offset + PAGE_SIZE if has_next and before is None else None,
        next_cursor=str(rows[PAGE_SIZE - 1][1]) if has_next else None,
    )


@router.get("/me")
def me(user: Annotated[User, Depends(require_admin)]) -> UserView:
    return UserView.model_validate(user)


@router.get("/clients")
def clients(
    db: Db, offset: Offset = 0, before: Before | None = None
) -> Page[ClientView]:
    return page(
        db,
        select(User).where(User.role == "client"),
        User.id,
        ClientView,
        offset,
        before,
    )


@router.get("/audit-log")
def audit_log(
    db: Db, offset: Offset = 0, before: Before | None = None
) -> Page[AuditEntry]:
    return page(db, select(AuditLog), AuditLog.id, AuditEntry, offset, before)


@router.get("/jobs")
def jobs(db: Db, offset: Offset = 0, before: Before | None = None) -> Page[JobSummary]:
    return page(db, select(Job), Job.id, JobSummary, offset, before)


@router.get("/jobs/{id}")
def get_job(id: JobId, db: Db) -> JobView:
    job = find_job(db, id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return JobView.model_validate(job)


@router.post("/license/check")
async def check_license(
    request: Request, user: Annotated[User, Depends(require_admin)], db: Db
) -> LicenseStatus:
    def record_attempt() -> None:
        audit(db, "license.check", "license", user_id=user.id, ip=client_ip(request))
        db.commit()

    await run_in_threadpool(record_attempt)
    return await get_license(request).refresh()
