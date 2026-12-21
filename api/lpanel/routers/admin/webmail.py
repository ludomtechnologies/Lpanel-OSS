from fastapi import APIRouter, HTTPException, Request

from lpanel.routers.admin.system import Admin
from lpanel.routers.dependencies import Agent, Db, client_ip, get_settings
from lpanel.services import webmail

router = APIRouter(prefix="/tools/webmail")


@router.get("")
async def webmail_settings(
    request: Request, agent: Agent, db: Db, user: Admin
) -> webmail.WebmailSettings:
    status = await webmail.status(agent)
    pending = webmail.pending_job(db)
    return webmail.WebmailSettings(
        installed=status.installed,
        enabled=status.enabled,
        host=status.configured_host,
        issue=status.issue,
        mail_hosting=get_settings(request).mail_hosting,
        pending_job_id=str(pending.id) if pending else None,
        url=webmail.url_for_host(status.host, get_settings(request)),
    )


@router.put("", status_code=202)
def set_webmail(
    body: webmail.WebmailChange, request: Request, db: Db, user: Admin
) -> webmail.WebmailJob:
    if body.enabled and not get_settings(request).mail_hosting:
        raise HTTPException(409, "Enable hosted mail before enabling webmail.")
    return webmail.enqueue(db, body.enabled, user.id, client_ip(request))
