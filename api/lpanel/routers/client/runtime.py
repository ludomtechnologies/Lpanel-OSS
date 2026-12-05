from typing import Annotated

from fastapi import APIRouter, Path, Request, Response
from pydantic import TypeAdapter

from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.client.resources import RATE_LIMITED, client_budget_errors
from lpanel.routers.dependencies import (
    Agent,
    Client,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    PanelAuth,
    client_ip,
    require_license_active,
)
from lpanel.services import runtime

router = APIRouter()
AppId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]


@router.get("/runtimes")
def installed_runtimes(_user: Client, agent: Agent) -> runtime.RuntimeInventory:
    with site_errors():
        return runtime.inventory(agent)


@router.get("/sites/{id}/runtime", responses={429: RATE_LIMITED})
def site_runtime(
    id: SiteId,
    user: Client,
    auth: PanelAuth,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> runtime.SiteRuntime:
    with site_errors(), client_budget_errors():
        return runtime.site_runtime(
            db,
            agent,
            database_path,
            id,
            user.id,
            include_redis_password=auth.access == "full",
        )


@router.post(
    "/sites/{id}/runtime/apps",
    status_code=201,
    responses={402: {"model": LicenseRestrictionResponse}},
)
def create_runtime_app(
    id: SiteId,
    data: runtime.AppInput,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> runtime.AppView:
    require_license_active(request)
    with site_errors(), client_budget_errors():
        operation = runtime.SiteOperation(
            id,
            user.id,
            "create",
            {"name": data.name, "app": data.model_dump(mode="json", exclude={"name"})},
            client_ip(request),
        )
        return runtime.mutate(
            db, agent, database_path, operation, TypeAdapter(runtime.AppView)
        )


@router.post("/sites/{id}/runtime/apps/{app_id}")
def control_runtime_app(
    id: SiteId,
    app_id: AppId,
    data: runtime.AppControl,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> runtime.AppView:
    with site_errors(), client_budget_errors():
        operation = runtime.SiteOperation(
            id,
            user.id,
            "control",
            {"id": app_id, "operation": data.operation},
            client_ip(request),
        )
        return runtime.mutate(
            db, agent, database_path, operation, TypeAdapter(runtime.AppView)
        )


@router.get("/sites/{id}/runtime/apps/{app_id}/logs")
def runtime_app_logs(
    id: SiteId,
    app_id: AppId,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> runtime.AppLogs:
    with site_errors():
        return runtime.app_logs(db, agent, database_path, id, user.id, app_id)


@router.post(
    "/sites/{id}/runtime/redis",
    status_code=201,
    responses={402: {"model": LicenseRestrictionResponse}},
)
def enable_site_redis(
    id: SiteId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> runtime.RedisConnection:
    require_license_active(request)
    with site_errors(), client_budget_errors():
        operation = runtime.SiteOperation(
            id, user.id, "cache_enable", {}, client_ip(request)
        )
        return runtime.mutate(
            db, agent, database_path, operation, TypeAdapter(runtime.RedisConnection)
        )


@router.delete("/sites/{id}/runtime/redis", status_code=204)
def disable_site_redis(
    id: SiteId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with site_errors(), client_budget_errors():
        operation = runtime.SiteOperation(
            id, user.id, "cache_disable", {}, client_ip(request)
        )
        runtime.mutate(db, agent, database_path, operation, TypeAdapter(type(None)))
    return Response(status_code=204)
