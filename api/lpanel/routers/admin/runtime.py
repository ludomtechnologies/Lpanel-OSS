from typing import Annotated

from fastapi import APIRouter, Depends, Request

from lpanel.models import User
from lpanel.routers.admin.sites import site_errors
from lpanel.routers.dependencies import Agent, Db, client_ip, require_admin
from lpanel.services import runtime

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
