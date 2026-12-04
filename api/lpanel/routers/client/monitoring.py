from time import time

from fastapi import APIRouter, HTTPException

from lpanel.routers.admin.monitoring import IncidentCursor, Month
from lpanel.routers.admin.pagination import BeforeId
from lpanel.routers.admin.sites import SiteId
from lpanel.routers.dependencies import Client, Db
from lpanel.services.monitoring import uptime

router = APIRouter(prefix="/sites")


@router.get("/uptime")
def site_uptime(
    db: Db,
    user: Client,
    month: Month | None = None,
    before_id: BeforeId | None = None,
) -> uptime.UptimeReport:
    return uptime.report(db, month, before_id, int(time()), owner_id=user.id)


@router.get("/{id}/uptime/incidents")
def site_incidents(
    id: SiteId,
    db: Db,
    user: Client,
    before: IncidentCursor | None = None,
) -> uptime.IncidentPage:
    incidents = uptime.incidents(db, f"site:{id}", before, owner_id=user.id)
    if incidents is None:
        raise HTTPException(404, "Site not found.")
    return incidents
