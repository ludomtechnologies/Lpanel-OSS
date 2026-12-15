from fastapi import APIRouter, Request

from lpanel.routers.admin.system import Admin
from lpanel.routers.dependencies import (
    Agent,
    Db,
    client_ip,
    get_settings,
)
from lpanel.services import ftp, system

router = APIRouter(prefix="/tools/ftp")


@router.get("")
async def ftp_settings(
    request: Request, agent: Agent, db: Db, user: Admin
) -> ftp.FtpSettingsView:
    status = await system.call_agent(
        agent, "ftp.manage", ftp.FtpOverview, {"action": "status"}
    )
    pending = ftp.pending_job(db)
    return ftp.FtpSettingsView(
        **status.model_dump(),
        host=get_settings(request).mail_host,
        port=ftp.PORT,
        passive_ports="50000–50127",
        pending_job_id=str(pending.id) if pending else None,
    )


@router.put("", status_code=202)
def set_ftp_settings(
    body: ftp.FtpSetting,
    request: Request,
    db: Db,
    user: Admin,
) -> ftp.FtpJob:
    return ftp.enqueue(db, body, user.id, client_ip(request))
