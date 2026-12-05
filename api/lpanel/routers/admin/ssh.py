from fastapi import APIRouter, Depends, Request
from starlette.concurrency import run_in_threadpool

from lpanel.routers.admin.tools import Admin
from lpanel.routers.dependencies import Agent, Db, client_ip, require_license_active
from lpanel.services import ssh, system

router = APIRouter(prefix="/tools/ssh")


@router.get("")
async def component_status(agent: Agent, db: Db) -> ssh.ComponentView:
    status = await system.call_agent(agent, "ssh.status", ssh.ComponentStatus)
    return ssh.ComponentView(
        **status.model_dump(),
        pending_job_id=await run_in_threadpool(ssh.pending_job, db),
    )


@router.post("/enable", status_code=202, dependencies=[Depends(require_license_active)])
def enable_component(db: Db, user: Admin, request: Request) -> ssh.EnableAccepted:
    return ssh.EnableAccepted(
        job_id=ssh.enqueue_enable(db, user.id, client_ip(request))
    )
