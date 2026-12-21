from fastapi import APIRouter, Request
from pydantic import BaseModel

from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.client.resources import client_budget_errors
from lpanel.routers.dependencies import (
    Agent,
    Client,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_license_active,
)
from lpanel.services import site_copy

router = APIRouter()


class SiteCopyQueued(BaseModel):
    job_id: str


@router.post(
    "/sites/{id}/copy",
    status_code=202,
    responses={402: {"model": LicenseRestrictionResponse}},
)
def copy_site(
    id: SiteId,
    body: site_copy.CopyRequest,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> SiteCopyQueued:
    with site_errors(), client_budget_errors():
        job = site_copy.queue(
            db,
            agent,
            database_path,
            get_settings(request),
            id,
            user,
            client_ip(request),
            body,
            lambda: require_license_active(request),
        )
    return SiteCopyQueued(job_id=str(job.id))
