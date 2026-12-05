from fastapi import APIRouter, HTTPException

from lpanel.models import Site
from lpanel.routers.admin.monitoring import Month
from lpanel.routers.admin.pagination import BeforeId, Page, page
from lpanel.routers.admin.sites import SiteId
from lpanel.routers.dependencies import Agent, Client, Db
from lpanel.services import traffic

admin_router = APIRouter(prefix="/traffic")
client_router = APIRouter(prefix="/traffic")


def _sites(
    db: Db, before_id: BeforeId | None, owner_id: int | None
) -> Page[traffic.TrafficSite]:
    return page(
        db,
        traffic.traffic_sites(owner_id),
        Site.id,
        before_id,
        traffic.TrafficSite.model_validate,
    )


@admin_router.get("/sites")
def admin_traffic_sites(
    db: Db, before_id: BeforeId | None = None
) -> Page[traffic.TrafficSite]:
    return _sites(db, before_id, None)


@client_router.get("/sites")
def client_traffic_sites(
    db: Db, user: Client, before_id: BeforeId | None = None
) -> Page[traffic.TrafficSite]:
    return _sites(db, before_id, user.id)


async def _report(
    db: Db, agent: Agent, site_id: int, month: str | None, owner_id: int | None
) -> traffic.TrafficReport:
    try:
        return await traffic.report(db, agent, site_id, month, owner_id)
    except traffic.TrafficSiteNotFound:
        raise HTTPException(404, "Site not found.") from None
    except traffic.TrafficUnavailable:
        raise HTTPException(503, "Traffic report unavailable.") from None


@admin_router.get("/sites/{id}")
async def admin_traffic_report(
    id: SiteId, db: Db, agent: Agent, month: Month | None = None
) -> traffic.TrafficReport:
    return await _report(db, agent, id, month, None)


@client_router.get("/sites/{id}")
async def client_traffic_report(
    id: SiteId,
    db: Db,
    agent: Agent,
    user: Client,
    month: Month | None = None,
) -> traffic.TrafficReport:
    return await _report(db, agent, id, month, user.id)
