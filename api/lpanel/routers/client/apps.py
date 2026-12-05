from fastapi import APIRouter, HTTPException, Request

from lpanel.routers.admin.sites import SiteId
from lpanel.routers.client.resources import client_budget_errors
from lpanel.routers.dependencies import Agent, Client, Db, client_ip
from lpanel.services import quick_apps, wordpress
from lpanel.services.quick_apps import (
    AppLogin,
    AppSettings,
    AppTarget,
    AppUpdateJob,
    InstalledApp,
    WordPressTarget,
)

router = APIRouter()


@router.get("/apps", response_model_exclude_defaults=True)
def catalog(_user: Client, db: Db) -> list[AppSettings]:
    return [app for app in quick_apps.read_settings(db) if app.enabled]


@router.get("/sites/{id}/apps", response_model_exclude_unset=True)
async def installed_apps(
    id: SiteId, request: Request, user: Client, db: Db, agent: Agent
) -> list[InstalledApp]:
    with db.begin():
        target = quick_apps.owned_site(db, id, user.id)
    if target is None:
        raise HTTPException(404, "Site not found.")
    with client_budget_errors():
        request.app.state.wordpress_reads.reserve(target[1].id)
    return await quick_apps.list_installed(agent, *target)


@router.post("/sites/{id}/apps/update", status_code=202)
async def update_app(
    id: SiteId, body: AppTarget, request: Request, user: Client, db: Db, agent: Agent
) -> AppUpdateJob:
    with db.begin():
        target = quick_apps.owned_site(db, id, user.id)
        if target is None or target[1].status != "active":
            raise HTTPException(404, "Active site not found.")

    with client_budget_errors():
        request.app.state.wordpress_reads.reserve(target[1].id)
    apps = await quick_apps.list_installed(agent, *target)
    app = next(
        (app for app in apps if app.path == body.path and app.app != "wordpress"), None
    )
    if app is None:
        raise HTTPException(404, "Installed app not found.")
    try:
        with client_budget_errors():
            job = wordpress.queue(
                db,
                id,
                user.id,
                client_ip(request),
                wordpress.UPDATE,
                {"path": app.path, "app": app.app},
                active=True,
            )
    except wordpress.QueueLimitReached as exc:
        raise HTTPException(429, "An app update is already pending.") from exc
    if job is None:
        raise HTTPException(404, "Active site not found.")
    return AppUpdateJob(id=str(job.id))


@router.post("/sites/{id}/apps/login", response_model_exclude_none=True)
async def login_app(
    id: SiteId,
    body: AppTarget | WordPressTarget,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
) -> AppLogin:
    with client_budget_errors():
        target = quick_apps.authorize_login(db, id, user.id, body, client_ip(request))
    if target is None:
        raise HTTPException(404, "Active site not found.")
    return await quick_apps.login(agent, *target, body)
