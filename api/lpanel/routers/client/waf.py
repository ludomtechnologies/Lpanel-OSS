from fastapi import APIRouter, Request

from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.client.resources import client_budget_errors
from lpanel.routers.dependencies import Agent, Client, DatabasePath, Db, client_ip
from lpanel.services import waf

router = APIRouter(prefix="/sites/{id}/waf")


@router.get("")
def site_settings(
    id: SiteId, db: Db, agent: Agent, database_path: DatabasePath, user: Client
) -> waf.WafSiteView:
    with site_errors():
        return waf.site_settings(db, agent, database_path, id, user.id)


@router.put("")
def save_settings(
    id: SiteId,
    body: waf.WafSettings,
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    user: Client,
) -> waf.WafSiteView:
    with site_errors(), client_budget_errors():
        return waf.save_settings(
            db, agent, database_path, id, user.id, body, client_ip(request)
        )


@router.get("/audit")
def site_audit(
    id: SiteId, db: Db, agent: Agent, database_path: DatabasePath, user: Client
) -> waf.WafAudit:
    with site_errors(), client_budget_errors():
        return waf.site_audit(db, agent, database_path, id, user.id)
