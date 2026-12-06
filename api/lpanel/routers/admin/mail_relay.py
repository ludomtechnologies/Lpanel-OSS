from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from lpanel.agent import AgentError
from lpanel.models import User
from lpanel.routers.dependencies import Agent, Db, client_ip, require_admin
from lpanel.services import auth, mail_relay
from lpanel.services.audit import audit

router = APIRouter(prefix="/mail/relay", dependencies=[Depends(require_admin)])
Admin = Annotated[User, Depends(require_admin)]


def _record(db: Session, user_id: int, ip: str, action: str) -> None:
    audit(db, action, "mail.relay", user_id=user_id, ip=ip)
    db.commit()


@router.get("")
async def get_relay(agent: Agent) -> mail_relay.RelayView:
    return await mail_relay.show(agent)


@router.put("")
async def set_relay(
    data: mail_relay.RelaySettings, request: Request, user: Admin, db: Db, agent: Agent
) -> mail_relay.RelayView:
    await run_in_threadpool(
        _record, db, user.id, client_ip(request), "mail.relay_set_requested"
    )
    return await mail_relay.save(agent, data)


@router.delete("")
async def disable_relay(
    request: Request, user: Admin, db: Db, agent: Agent
) -> mail_relay.RelayView:
    await run_in_threadpool(
        _record, db, user.id, client_ip(request), "mail.relay_disable_requested"
    )
    return await mail_relay.disable(agent)


@router.post("/test")
async def test_relay(
    data: mail_relay.RelayTest, request: Request, user: Admin, db: Db, agent: Agent
) -> mail_relay.RelayDelivery:
    user_id, ip = user.id, client_ip(request)
    try:
        await run_in_threadpool(auth.charge_admin_attempt, db, "relay_test", user_id)
    except auth.RateLimited:
        raise HTTPException(429, "Too many test emails. Try again later.") from None
    await run_in_threadpool(_record, db, user_id, ip, "mail.relay_test_requested")
    try:
        return await mail_relay.test(agent, data.to)
    except AgentError:
        await run_in_threadpool(_record, db, user_id, ip, "mail.relay_test_failed")
        raise
