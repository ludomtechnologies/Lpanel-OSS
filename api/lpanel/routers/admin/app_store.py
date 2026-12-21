from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from lpanel.models import User
from lpanel.routers.admin.sites import site_errors
from lpanel.routers.dependencies import (
    Agent,
    Db,
    client_ip,
    get_license,
    get_settings,
    require_admin,
)
from lpanel.services import app_store, system
from lpanel.services.audit import audit

router = APIRouter(prefix="/app-store")


@router.get("")
async def status(db: Db, agent: Agent, response: Response) -> app_store.AppStoreStatus:
    with site_errors():
        result = await system.call_agent(
            agent, app_store.OP, app_store.AppStoreStatus, {"action": "status"}
        )
    current = app_store.pending(db)
    result.pending_job_id = str(current.id) if current else None
    response.headers["Cache-Control"] = "no-store"
    return result


@router.post("", status_code=202)
def change(
    data: app_store.AppStoreChange,
    request: Request,
    db: Db,
    user: Annotated[User, Depends(require_admin)],
) -> app_store.AppStoreAccepted:
    if isinstance(data, (app_store.AppStoreEnable, app_store.AppStoreInstall)):
        get_license(request).require_active()
    with site_errors():
        return app_store.enqueue(
            db, data, get_settings(request), user.id, client_ip(request)
        )


@router.get("/{app}/logs")
async def logs(
    app: app_store.App, agent: Agent, response: Response
) -> app_store.AppStoreLogs:
    response.headers["Cache-Control"] = "no-store"
    with site_errors():
        return await system.call_agent(
            agent, app_store.OP, app_store.AppStoreLogs, {"action": "logs", "app": app}
        )


@router.post("/{app}/setup")
async def setup(
    app: app_store.App,
    agent: Agent,
    request: Request,
    response: Response,
    db: Db,
    user: Annotated[User, Depends(require_admin)],
) -> app_store.AppStoreSetup:
    with site_errors():
        result = await system.call_agent(
            agent,
            app_store.OP,
            app_store.AppStoreSetup,
            {"action": "setup", "app": app},
        )
    audit(
        db,
        "app_store.setup_credentials",
        f"app_store:{app}",
        user_id=user.id,
        ip=client_ip(request),
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return result
