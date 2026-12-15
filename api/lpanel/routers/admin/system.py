from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from lpanel.models import Job, Order, User
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    client_ip,
    require_admin,
)
from lpanel.routers.jobs import JobId
from lpanel.services import system
from lpanel.services.audit import audit

router = APIRouter(dependencies=[Depends(require_admin)])
Admin = Annotated[User, Depends(require_admin)]
ServiceName = Annotated[str, Path(max_length=32)]


class RebuildRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dry_run: StrictBool = False


class ServiceConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmed: StrictBool = False


class DashboardCounts(BaseModel):
    orders: int
    pending_orders: int
    failed_jobs: int


@router.get("/system/dashboard-counts")
def dashboard_counts(db: Db) -> DashboardCounts:
    orders, pending = db.execute(
        select(
            func.count(),
            func.count().filter(
                Order.status == "pending", Order.confirmed_at.is_not(None)
            ),
        ).select_from(Order)
    ).one()
    failed = db.scalar(
        select(func.count()).select_from(Job).where(Job.status == "failed")
    )
    return DashboardCounts(
        orders=orders, pending_orders=pending, failed_jobs=failed or 0
    )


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


@router.get("/system/info", response_model_exclude_unset=True)
async def system_info(agent: Agent) -> system.SystemInfo:
    return await system.call_agent(agent, "system.info", system.SystemInfo)


@router.get("/system/services/{service}")
async def service_status(service: ServiceName, agent: Agent) -> system.ServiceStatus:
    return await system.call_agent(
        agent, "service.status", system.ServiceStatus, {"service": service}
    )


@router.get("/system/services")
async def managed_services(agent: Agent) -> system.ManagedServices:
    return await system.call_agent(agent, "service.list", system.ManagedServices)


@router.get("/system/service-operations/{job_id}")
def get_service_operation(job_id: JobId, db: Db) -> system.ServiceOperationView:
    operation = system.get_service_operation(db, job_id)
    if operation is None:
        raise HTTPException(404, "Service operation not found.")
    return operation


@router.post("/system/services/nginx/{action}/{job_id}", status_code=204)
def acknowledge_nginx_control(
    action: system.NginxDisruptiveAction,
    job_id: JobId,
    db: Db,
    user: Admin,
    request: Request,
) -> Response:
    if not system.acknowledge_nginx_control(
        db, action, job_id, user.id, client_ip(request)
    ):
        raise HTTPException(404, "No pending nginx operation was found.")
    return Response(status_code=204)


@router.post(
    "/system/services/{service}/{action}",
    status_code=202,
    response_model=system.ServiceOperationAccepted,
    responses={409: {"model": system.ServiceOperationAccepted}},
)
async def control_service(
    service: ServiceName,
    action: system.ServiceAction,
    agent: Agent,
    db: Db,
    user: Admin,
    request: Request,
    body: ServiceConfirmation | None = None,
) -> system.ServiceOperationAccepted | Response:
    confirmed = bool(body and body.confirmed)
    await agent.call(
        "service.validate",
        {"service": service, "confirmed": confirmed},
        response_timeout=5.0,
    )
    try:
        return await run_in_threadpool(
            system.prepare_service_control,
            db,
            service,
            action,
            confirmed,
            user.id,
            client_ip(request),
        )
    except system.ServiceOperationBusy as error:
        return JSONResponse({"job_id": error.job_id}, status_code=409)


@router.post("/system/rebuild")
def rebuild(
    agent: Agent,
    db: Db,
    database_path: DatabasePath,
    user: Admin,
    request: Request,
    body: RebuildRequest | None = None,
) -> system.RebuildPlan:
    return system.rebuild(
        db,
        agent,
        database_path=database_path,
        dry_run=body.dry_run if body else False,
        user_id=user.id,
        ip=client_ip(request),
    )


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
