from fastapi import APIRouter, Depends, Request
from starlette.concurrency import run_in_threadpool

from lpanel.routers.account_errors import account_errors
from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.admin.tools import Admin
from lpanel.routers.dependencies import Agent, Db, client_ip, require_license_active
from lpanel.services import php_policy, ssh, system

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


@router.get("/{account_id}/php")
def get_cli_php(
    account_id: AccountId, db: Db, user: Admin, agent: Agent
) -> php_policy.CliView:
    with account_errors():
        return php_policy.cli_view(db, agent, account_id, None)


@router.patch("/{account_id}/php")
def set_cli_php(
    account_id: AccountId,
    data: php_policy.CliChoice,
    request: Request,
    db: Db,
    user: Admin,
    agent: Agent,
) -> php_policy.CliView:
    with account_errors():
        return php_policy.set_cli(
            db, agent, account_id, data, user.id, client_ip(request)
        )
