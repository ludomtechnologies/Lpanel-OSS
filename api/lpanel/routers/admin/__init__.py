from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from lpanel.models import Job, User
from lpanel.routers import (
    activity,
    dns,
    files,
    guard,
    notifications,
    resellers,
    site_error_logs,
    traffic,
    two_factor,
)
from lpanel.routers.admin import (
    accounts,
    app_store,
    apps,
    audit_log,
    backups,
    cpanel_imports,
    databases,
    firewall,
    ftp,
    license,
    mail_relay,
    monitoring,
    nodes,
    orders,
    php_versions,
    plans,
    runtime,
    settings,
    sites,
    ssh,
    system,
    tools,
    waf,
    webmail,
)
from lpanel.routers.admin.pagination import BeforeId, Page, page
from lpanel.routers.auth import UserProfile, UserView
from lpanel.routers.dependencies import (
    CSRF_HEADER,
    SESSION_COOKIE,
    Agent,
    Authenticated,
    BrowserAuth,
    Db,
    client_ip,
    require_admin,
)
from lpanel.routers.jobs import JobId, JobView
from lpanel.routers.mail import admin_router as mail_router
from lpanel.routers.user_ids import UserIdPath
from lpanel.services import admin, package_output
from lpanel.services.jobs import find_job

router = APIRouter(
    prefix="/api/admin", tags=["admin"], dependencies=[Depends(require_admin)]
)
versioned_router = APIRouter(
    prefix="/api/v1/admin", tags=["admin"], dependencies=[Depends(require_admin)]
)
versioned_router.include_router(mail_relay.router)
versioned_router.include_router(license.versioned_router)

router.include_router(accounts.router)
router.include_router(dns.admin_router)
router.include_router(apps.router)
router.include_router(app_store.router)
router.include_router(audit_log.router)
router.include_router(backups.router)
router.include_router(cpanel_imports.router)
router.include_router(ftp.router)
router.include_router(webmail.router)
router.include_router(databases.router)
router.include_router(firewall.router)
router.include_router(orders.router)
router.include_router(plans.router)
router.include_router(resellers.admin_router)
router.include_router(sites.router)
router.include_router(system.router)
router.include_router(license.router)
router.include_router(monitoring.router)
router.include_router(traffic.admin_router)
router.include_router(site_error_logs.admin_router)
router.include_router(settings.router)
router.include_router(runtime.router)
router.include_router(tools.router)
router.include_router(php_versions.router)
router.include_router(waf.router)
router.include_router(ssh.router)
router.include_router(nodes.router)
router.include_router(files.router)
router.include_router(guard.admin_router)
router.include_router(mail_router)
router.include_router(activity.admin_router)
router.include_router(two_factor.admin_router)
router.include_router(notifications.router)
router.include_router(notifications.admin_defaults_router)


class ClientView(UserProfile):
    id: str = Field(coerce_numbers_to_str=True)
    status: Literal["active", "disabled"]
    created_at: datetime
    reseller_id: str | None = Field(coerce_numbers_to_str=True)


class JobSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str = Field(coerce_numbers_to_str=True)
    kind: str
    status: Literal["queued", "running", "ok", "failed"]
    created_at: datetime
    finished_at: datetime | None


@router.get("/me")
def me(
    user: Annotated[User, Depends(require_admin)],
    current: BrowserAuth,
    response: Response,
) -> UserView:
    if current is not None:
        response.headers[CSRF_HEADER] = current[0].csrf_token
    return UserView.model_validate(user)


@router.get("/clients")
def clients(db: Db, before_id: BeforeId | None = None) -> Page[ClientView]:
    return page(
        db,
        select(User).where(User.role == "client"),
        User.id,
        before_id,
        ClientView.model_validate,
    )


@router.delete("/users/{user_id}", status_code=204)
def delete_user(
    user_id: UserIdPath,
    request: Request,
    db: Db,
    current: Authenticated,
) -> None:
    try:
        admin.delete_user(
            db,
            int(user_id),
            actor_id=current[1].id,
            session_token=request.cookies.get(SESSION_COOKIE),
            ip=client_ip(request),
        )
    except admin.AdminSessionExpired as exc:
        raise HTTPException(401, str(exc)) from exc
    except admin.UserNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except admin.UserDeletionConflict as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/jobs")
def jobs(db: Db, before_id: BeforeId | None = None) -> Page[JobSummary]:
    return page(db, select(Job), Job.id, before_id, JobSummary.model_validate)


@router.get("/jobs/{id}")
def get_job(id: JobId, db: Db) -> JobView:
    job = find_job(db, id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return JobView.model_validate(job)


@router.get("/jobs/{id}/output")
async def get_job_output(
    id: JobId, db: Db, agent: Agent, response: Response
) -> package_output.PackageOutput:
    job = find_job(db, id)
    if job is None or job.kind not in package_output.KINDS:
        raise HTTPException(404, "Package job not found.")
    response.headers["Cache-Control"] = "no-store"
    return await package_output.read(agent, job)
