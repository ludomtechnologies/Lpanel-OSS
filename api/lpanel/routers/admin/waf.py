from asyncio import run

from fastapi import APIRouter, Request

from lpanel.routers.admin.sites import site_errors
from lpanel.routers.admin.system import Admin
from lpanel.routers.dependencies import Agent, Db, client_ip
from lpanel.services import system, waf

router = APIRouter(prefix="/tools/waf")


@router.get("")
def component(db: Db, agent: Agent, _user: Admin) -> waf.WafComponentView:
    pending = waf.pending_job(db)
    if pending is not None:
        return waf.WafComponentView(
            enabled=False, unavailable_reason=None, pending_job_id=str(pending.id)
        )
    with site_errors():
        status = run(system.call_agent(agent, "waf.status", waf.WafComponentStatus))
    return waf.WafComponentView(**status.model_dump(), pending_job_id=None)


@router.post("/enable", status_code=202)
def enable(request: Request, db: Db, user: Admin) -> waf.WafEnableJob:
    return waf.WafEnableJob(job_id=waf.enqueue(db, user.id, client_ip(request)))
