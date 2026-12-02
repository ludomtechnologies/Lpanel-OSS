from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from lpanel.routers.admin.sites import SiteId
from lpanel.routers.client.resources import client_budget_errors
from lpanel.routers.dependencies import (
    Client,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_license_active,
)
from lpanel.routers.jobs import JobId
from lpanel.services import accounts, appinstall

router = APIRouter()


class AppInstallQueued(BaseModel):
    job_id: str
    password: str | None


class AppInstallPassword(BaseModel):
    password: str


@router.post(
    "/sites/{id}/appinstall",
    status_code=202,
    responses={402: {"model": LicenseRestrictionResponse}},
)
def install(
    id: SiteId,
    body: appinstall.AppInstallRequest,
    request: Request,
    user: Client,
    db: Db,
) -> AppInstallQueued:
    try:
        with client_budget_errors():
            job, password = appinstall.queue(
                db,
                id,
                user.id,
                client_ip(request),
                body,
                get_settings(request).secret_key.get_secret_value(),
                lambda: require_license_active(request),
            )
    except appinstall.SiteNotFound:
        raise HTTPException(404, "Site not found.") from None
    except accounts.AccountConflict as error:
        raise HTTPException(409, str(error)) from None
    return AppInstallQueued(job_id=str(job.id), password=password)


@router.post("/jobs/{id}/appinstall/password")
def recover_password(
    id: JobId, request: Request, user: Client, db: Db
) -> AppInstallPassword:
    password = appinstall.retrieve_password(
        db,
        id,
        user.id,
        client_ip(request),
        get_settings(request).secret_key.get_secret_value(),
    )
    if password is None:
        raise HTTPException(404, "The installation password is unavailable.")
    return AppInstallPassword(password=password)
