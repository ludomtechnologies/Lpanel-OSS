from typing import cast

from fastapi import APIRouter, HTTPException, Request

from lpanel.routers.dependencies import (
    Db,
    client_ip,
    get_agent,
    get_license,
    get_settings,
    has_host,
)
from lpanel.services import nodes

router = APIRouter(prefix="/api/nodes", tags=["node enrollment"])


def get_join_admission(request: Request) -> nodes.JoinAdmission:
    return cast(nodes.JoinAdmission, request.app.state.node_joins)


def _require_panel_host(request: Request) -> None:
    if not has_host(request, get_settings(request).panel_domain):
        raise HTTPException(404, "Not found.")


@router.post("/join", status_code=201)
async def join(body: nodes.NodeJoinRequest, request: Request) -> nodes.NodeJoined:
    _require_panel_host(request)
    return await nodes.join_node(
        body,
        request.app.state.db,
        get_settings(request),
        get_agent(request),
        get_license(request),
        client_ip(request),
        get_join_admission(request),
    )


@router.get("/join/status")
def join_status(request: Request, db: Db) -> nodes.NodeJoinStatus:
    _require_panel_host(request)
    return nodes.join_status(db, request.headers.getlist("authorization"))
