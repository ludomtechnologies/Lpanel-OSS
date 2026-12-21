from fastapi import APIRouter, Request

from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.client.resources import RATE_LIMITED, client_budget_errors
from lpanel.routers.dependencies import Agent, Client, DatabasePath, Db, client_ip
from lpanel.services import images

router = APIRouter(prefix="/sites/{id}/images")


@router.get("")
async def image_settings(
    id: SiteId, user: Client, db: Db, agent: Agent, database_path: DatabasePath
) -> images.ImageSettings:
    with site_errors():
        return await images.status(db, agent, database_path, id, user.id)


@router.post("", status_code=202, responses={429: RATE_LIMITED})
def optimize_images(
    id: SiteId, body: images.OptimizeImages, request: Request, user: Client, db: Db
) -> images.ImageJob:
    with site_errors(), client_budget_errors():
        return images.queue(db, id, user.id, client_ip(request), body)


@router.put("/webp", status_code=202, responses={429: RATE_LIMITED})
def set_webp_serving(
    id: SiteId, body: images.WebpSettings, request: Request, user: Client, db: Db
) -> images.ImageJob:
    with site_errors(), client_budget_errors():
        return images.queue(db, id, user.id, client_ip(request), body)
