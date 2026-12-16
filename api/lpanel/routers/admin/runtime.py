from typing import Annotated

from fastapi import APIRouter, Depends, Request

from lpanel.models import User
from lpanel.routers.admin.sites import site_errors
from lpanel.routers.dependencies import Agent, Db, client_ip, require_admin
from lpanel.services import runtime, runtime_jobs

router = APIRouter(prefix="/runtime")


@router.get("/redis")
def get_redis_settings(db: Db, agent: Agent) -> runtime.RedisSettings:
    with site_errors():
        return runtime.redis_settings(db, agent)


@router.put("/redis")
def update_redis_settings(
    data: runtime.RedisSetting,
    request: Request,
    db: Db,
    agent: Agent,
    user: Annotated[User, Depends(require_admin)],
) -> runtime.RedisSettings:
    with site_errors():
        return runtime.set_redis_settings(db, agent, data, user.id, client_ip(request))


@router.get("")
def app_runtime_status(db: Db, agent: Agent) -> runtime.AppRuntimeStatus:
    with site_errors():
        return runtime_jobs.status(db, agent)


@router.put("")
def update_app_runtime_settings(
    data: runtime.AppRuntimeSettings,
    request: Request,
    db: Db,
    user: Annotated[User, Depends(require_admin)],
) -> runtime.AppRuntimeSettings:
    return runtime.set_app_settings(db, data, user.id, client_ip(request))


@router.post("/packages", status_code=202)
def change_runtime_packages(
    data: runtime_jobs.RuntimeChange,
    request: Request,
    db: Db,
    user: Annotated[User, Depends(require_admin)],
) -> runtime_jobs.Accepted:
    with site_errors():
        return runtime_jobs.enqueue_install(db, data, user.id, client_ip(request))
