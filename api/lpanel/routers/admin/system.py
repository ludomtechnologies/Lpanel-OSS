from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from lpanel.models import User
from lpanel.routers.dependencies import Agent, Db, client_ip, require_admin
from lpanel.services import system
from lpanel.services.audit import audit

router = APIRouter(dependencies=[Depends(require_admin)])
Admin = Annotated[User, Depends(require_admin)]
ServiceName = Annotated[str, Path(max_length=32)]


class RebuildRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dry_run: StrictBool = False


def record_request(
    db: Session,
    action: str,
    target: str,
    actor_id: int,
    ip: str,
    details: dict[str, object] | None = None,
) -> None:
    # Commit the request before the RPC. An update can restart this process,
    # and a lost reply does not tell us whether an operation took effect.
    with db.begin():
        audit(db, action, target, user_id=actor_id, ip=ip, details=details)


@router.get("/system/info")
async def system_info(agent: Agent) -> system.SystemInfo:
    return await system.call_agent(agent, "system.info", system.SystemInfo)


@router.get("/system/services/{service}")
async def service_status(service: ServiceName, agent: Agent) -> system.ServiceStatus:
    return await system.call_agent(
        agent, "service.status", system.ServiceStatus, {"service": service}
    )


@router.post("/system/services/{service}/restart")
async def restart_service(
    service: ServiceName, agent: Agent, db: Db, user: Admin, request: Request
) -> system.ServiceRestart:
    await run_in_threadpool(
        record_request, db, "service.restart", service, user.id, client_ip(request)
    )
    return await system.call_agent(
        agent, "service.restart", system.ServiceRestart, {"service": service}
    )


@router.post("/system/rebuild")
async def rebuild(
    agent: Agent,
    db: Db,
    user: Admin,
    request: Request,
    body: RebuildRequest | None = None,
) -> system.RebuildPlan:
    dry_run = body.dry_run if body else False
    chunks = await run_in_threadpool(system.rebuild_chunks, db)
    await run_in_threadpool(
        record_request,
        db,
        "system.rebuild",
        "system",
        user.id,
        client_ip(request),
        {"dry_run": dry_run},
    )
    return await system.rebuild(agent, chunks, dry_run)


@router.get("/updates")
def get_updates() -> system.Updates:
    return system.read_updates()


@router.post("/updates/check")
async def check_update(
    agent: Agent, db: Db, user: Admin, request: Request
) -> system.UpdateCheck:
    await run_in_threadpool(
        record_request, db, "update.check", "panel", user.id, client_ip(request)
    )
    return await system.call_agent(agent, "update.check", system.UpdateCheck)


@router.post("/updates/apply", status_code=202)
async def apply_update(
    agent: Agent, db: Db, user: Admin, request: Request
) -> system.UpdateApply:
    await run_in_threadpool(
        record_request, db, "update.apply", "panel", user.id, client_ip(request)
    )
    return await system.call_agent(agent, "update.apply", system.UpdateApply)
