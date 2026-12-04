from fastapi import APIRouter, Request

from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.client.resources import client_budget_errors
from lpanel.routers.dependencies import (
    Agent,
    Client,
    DatabasePath,
    Db,
    client_ip,
    get_license,
)
from lpanel.services import hosting_tools as tools

router = APIRouter()


@router.get("/accounts/{id}/cron-jobs")
def cron_jobs(
    id: AccountId, user: Client, db: Db, agent: Agent, database_path: DatabasePath
) -> tools.CronSettingsView:
    with site_errors():
        return tools.cron_settings(db, agent, database_path, id, user)


@router.put("/accounts/{id}/cron-jobs")
def save_cron_jobs(
    id: AccountId,
    body: tools.CronSettings,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> tools.CronSettingsView:
    with site_errors():
        return tools.save_cron_settings(
            db,
            agent,
            database_path,
            id,
            user,
            body,
            client_ip(request),
            get_license(request).require_active,
        )


@router.get("/sites/{id}/tools")
def site_tools(
    id: SiteId, user: Client, db: Db, agent: Agent, database_path: DatabasePath
) -> tools.SiteToolsView:
    with site_errors():
        return tools.site_tools(db, agent, database_path, id, user)


@router.put("/sites/{id}/tools")
def save_site_tools(
    id: SiteId,
    body: tools.SiteToolsUpdate,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> tools.SiteToolsView:
    with site_errors(), client_budget_errors():
        return tools.save_site_tools(
            db,
            agent,
            database_path,
            id,
            user,
            body,
            client_ip(request),
            get_license(request).require_active,
        )
