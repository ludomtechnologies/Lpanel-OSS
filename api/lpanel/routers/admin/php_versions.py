from fastapi import APIRouter, Request
from starlette.concurrency import run_in_threadpool

from lpanel.routers.admin.system import Admin
from lpanel.routers.dependencies import Agent, Db, client_ip
from lpanel.services import php_versions as php
from lpanel.services import system

router = APIRouter(prefix="/tools/php-versions")


def pending_id(db: Db) -> str | None:
    pending = php.pending_job(db)
    return str(pending.id) if pending is not None else None


@router.get("")
async def get_php_versions(agent: Agent, db: Db) -> php.PhpVersionsView:
    catalog = await system.call_agent(agent, "php.list", php.PhpVersionCatalog)
    return php.PhpVersionsView(
        **catalog.model_dump(), pending_job_id=await run_in_threadpool(pending_id, db)
    )


@router.post("", status_code=202)
def manage_php_version(
    body: php.PhpChangeRequest, request: Request, db: Db, user: Admin
) -> php.PhpChangeAccepted:
    return php.PhpChangeAccepted(
        job_id=php.enqueue(db, body.change, user.id, client_ip(request))
    )
