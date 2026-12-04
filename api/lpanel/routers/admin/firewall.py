from fastapi import APIRouter, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from lpanel.routers.admin.system import Admin, record_request
from lpanel.routers.dependencies import Agent, Db, client_ip, get_settings
from lpanel.services import firewall
from lpanel.services.firewall import (
    FirewallDecision,
    FirewallStage,
    FirewallStatus,
    FirewallUnban,
)

router = APIRouter(prefix="/firewall")


def access(request: Request) -> tuple[str, str]:
    remote = client_ip(request)
    peer = (
        remote
        if get_settings(request).api_proxy_socket is None
        else getattr(request.state, "firewall_ingress_ip", None)
    )
    if remote == "unknown" or not isinstance(peer, str):
        raise HTTPException(409, "The firewall could not verify your network address.")
    return remote, peer


@router.get("")
async def firewall_status(agent: Agent) -> FirewallStatus:
    return await firewall.status(agent)


@router.put("")
async def stage(
    data: FirewallStage, request: Request, agent: Agent, db: Db, user: Admin
) -> FirewallStatus:
    remote, peer = access(request)
    await run_in_threadpool(
        record_request,
        db,
        "firewall.stage",
        "panel",
        user.id,
        remote,
        {"revision": data.revision, "policy": data.policy.model_dump(mode="json")},
    )
    return await firewall.stage(agent, data, remote, peer)


@router.post("/confirm")
async def confirm(
    data: FirewallDecision, request: Request, agent: Agent, db: Db, user: Admin
) -> FirewallStatus:
    remote, peer = access(request)
    await run_in_threadpool(
        record_request,
        db,
        "firewall.confirm",
        "panel",
        user.id,
        remote,
        {"revision": data.revision},
    )
    return await firewall.decide(agent, "confirm", data.revision, remote, peer)


@router.post("/cancel")
async def cancel(
    data: FirewallDecision, request: Request, agent: Agent, db: Db, user: Admin
) -> FirewallStatus:
    remote, peer = access(request)
    await run_in_threadpool(
        record_request,
        db,
        "firewall.cancel",
        "panel",
        user.id,
        remote,
        {"revision": data.revision},
    )
    return await firewall.decide(agent, "cancel", data.revision, remote, peer)


@router.post("/unban")
async def unban(
    data: FirewallUnban, request: Request, agent: Agent, db: Db, user: Admin
) -> FirewallStatus:
    await run_in_threadpool(
        record_request, db, "firewall.unban", data.ip, user.id, client_ip(request)
    )
    return await firewall.unban(agent, data.ip)
