from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

from lpanel.routers import activity, dns, files, guard, traffic
from lpanel.routers.auth import (
    NewPassword,
    UserView,
    password_hash_busy,
    too_many_attempts,
)
from lpanel.routers.client import (
    appinstall,
    apps,
    backups,
    ftp,
    git_repositories,
    hosting_tools,
    monitoring,
    orders,
    resources,
    runtime,
    ssh,
    terminal,
    waf,
    webdav,
    wordpress,
)
from lpanel.routers.dependencies import (
    Authenticated,
    Client,
    Db,
    client_ip,
    require_client,
)
from lpanel.routers.jobs import JobId, JobView
from lpanel.routers.mail import client_router as mail_router
from lpanel.services import appinstall as appinstall_service
from lpanel.services import auth
from lpanel.services.jobs import find_job

router = APIRouter(prefix="/api/client", tags=["client"])
router.include_router(resources.router)
router.include_router(dns.client_router)
router.include_router(orders.router)
router.include_router(wordpress.router)
router.include_router(appinstall.router)
router.include_router(apps.router)
router.include_router(files.router, dependencies=[Depends(require_client)])
router.include_router(hosting_tools.router)
router.include_router(waf.router)
router.include_router(runtime.router)
router.include_router(guard.client_router)
router.include_router(monitoring.router)
router.include_router(traffic.client_router)
router.include_router(mail_router)
router.include_router(backups.router)
router.include_router(ftp.router)
router.include_router(webdav.router)
router.include_router(git_repositories.router)
router.include_router(activity.client_router)
router.include_router(ssh.router)
router.include_router(terminal.router)


class ClientProfileView(BaseModel):
    user: UserView
    csrf_token: str


class ClientProfileEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=254)
    ]


class ClientPasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr = Field(min_length=1, max_length=1024)
    new_password: NewPassword


class ClientJobView(JobView):
    app_install_password_available: bool


@router.get("/me")
def me(user: Client) -> UserView:
    return UserView.model_validate(user)


@router.get("/phpmyadmin-auth", status_code=204, include_in_schema=False)
@router.get("/phpmyadmin/auth", status_code=204, include_in_schema=False)
def phpmyadmin_auth(user: Client) -> Response:
    return Response(
        status_code=204,
        headers={"X-Lpanel-Pma-User": str(user.id), "X-Lpanel-Client": str(user.id)},
    )


@router.get("/profile")
def get_profile(current: Authenticated, user: Client) -> ClientProfileView:
    return ClientProfileView(
        user=UserView.model_validate(user), csrf_token=current[0].csrf_token
    )


@router.patch("/profile")
def update_profile(
    data: ClientProfileEdit, request: Request, user: Client, db: Db
) -> UserView:
    updated = auth.update_client_name(db, user.id, data.name, client_ip(request))
    if updated is None:
        raise HTTPException(401, "Authentication required.")
    return UserView.model_validate(updated)


@router.post("/profile/password", status_code=204)
def change_password(
    data: ClientPasswordChange,
    request: Request,
    current: Authenticated,
    user: Client,
    db: Db,
) -> Response:
    try:
        changed = auth.change_client_password(
            db,
            user,
            current[0],
            data.current_password.get_secret_value(),
            data.new_password.get_secret_value(),
            client_ip(request),
        )
    except auth.RateLimited:
        raise too_many_attempts() from None
    except auth.PasswordHashBusy:
        raise password_hash_busy() from None
    if not changed:
        raise HTTPException(400, "Could not verify the current password.")
    return Response(status_code=204)


@router.get("/jobs/{id}")
def get_job(id: JobId, user: Client, db: Db) -> ClientJobView | JobView:
    job = find_job(db, id, owner_user_id=user.id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    view = JobView.model_validate(job)
    if job.kind != appinstall_service.INSTALL:
        return view
    return ClientJobView(
        **view.model_dump(),
        app_install_password_available=appinstall_service.password_available(
            job, user.id
        ),
    )
