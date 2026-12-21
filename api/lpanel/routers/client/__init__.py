from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

from lpanel.routers import (
    activity,
    dns,
    files,
    guard,
    notifications,
    site_error_logs,
    traffic,
)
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
    images,
    monitoring,
    orders,
    resources,
    runtime,
    site_copy,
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
from lpanel.services import guard as guard_service
from lpanel.services.jobs import find_job

router = APIRouter(prefix="/api/client", tags=["client"])
http_router = APIRouter(dependencies=[Depends(require_client)])
http_router.include_router(resources.router)
http_router.include_router(dns.client_router)
http_router.include_router(orders.router)
http_router.include_router(wordpress.router)
http_router.include_router(images.router)
http_router.include_router(appinstall.router)
http_router.include_router(site_copy.router)
http_router.include_router(apps.router)
http_router.include_router(files.router)
http_router.include_router(hosting_tools.router)
http_router.include_router(waf.router)
http_router.include_router(runtime.router)
http_router.include_router(guard.client_router)
http_router.include_router(monitoring.router)
http_router.include_router(traffic.client_router)
http_router.include_router(site_error_logs.client_router)
http_router.include_router(mail_router)
http_router.include_router(backups.router)
http_router.include_router(ftp.router)
http_router.include_router(webdav.router)
http_router.include_router(git_repositories.router)
http_router.include_router(activity.client_router)
http_router.include_router(notifications.router)
http_router.include_router(ssh.router)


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
    install_steps: list[appinstall_service.InstallStepEvent]
    install_target: appinstall_service.InstallTarget | None


@http_router.get("/me")
def me(user: Client) -> UserView:
    return UserView.model_validate(user)


@http_router.get("/phpmyadmin-auth", status_code=204, include_in_schema=False)
@http_router.get("/phpmyadmin/auth", status_code=204, include_in_schema=False)
def phpmyadmin_auth(user: Client) -> Response:
    return Response(
        status_code=204,
        headers={"X-Lpanel-Pma-User": str(user.id), "X-Lpanel-Client": str(user.id)},
    )


@http_router.get("/profile")
def get_profile(current: Authenticated, user: Client) -> ClientProfileView:
    return ClientProfileView(
        user=UserView.model_validate(user), csrf_token=current[0].csrf_token
    )


@http_router.patch("/profile")
def update_profile(
    data: ClientProfileEdit, request: Request, user: Client, db: Db
) -> UserView:
    updated = auth.update_client_name(db, user.id, data.name, client_ip(request))
    if updated is None:
        raise HTTPException(401, "Authentication required.")
    return UserView.model_validate(updated)


@http_router.post("/profile/password", status_code=204)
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


@http_router.get("/jobs/{id}")
def get_job(
    id: JobId, user: Client, db: Db, response: Response
) -> ClientJobView | JobView:
    job = find_job(db, id, owner_user_id=user.id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    response.headers["Cache-Control"] = "no-store"
    view = JobView.model_validate(job)
    if job.kind == guard_service.SCAN and job.status == "running":
        view.result = None
    if job.kind != appinstall_service.INSTALL:
        return view
    return ClientJobView(
        **view.model_dump(),
        install_steps=appinstall_service.step_events(job),
        install_target=appinstall_service.install_target(db, job, user.id),
        app_install_password_available=appinstall_service.password_available(
            job, user.id
        ),
    )


router.include_router(http_router)
# The WebSocket uses its own session, Origin, CSRF and account admission checks.
router.include_router(terminal.router)
