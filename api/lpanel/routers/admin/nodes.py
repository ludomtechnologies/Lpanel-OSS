from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request, Response

from lpanel.models import User
from lpanel.routers.dependencies import (
    Agent,
    Db,
    client_ip,
    get_settings,
    require_admin,
    require_license_active,
)
from lpanel.routers.nodes import get_join_admission
from lpanel.services import nodes

router = APIRouter(prefix="/nodes")
Admin = Annotated[User, Depends(require_admin)]


@router.get("")
def list_servers(request: Request, db: Db) -> nodes.NodeDirectory:
    return nodes.list_nodes(db, get_settings(request))


@router.post("/tokens", status_code=201, dependencies=[Depends(require_license_active)])
async def create_token(
    request: Request, agent: Agent, db: Db, user: Admin
) -> nodes.NodeTokenView:
    return await nodes.create_token(
        db,
        get_settings(request),
        agent,
        user.id,
        client_ip(request),
        get_join_admission(request),
    )


@router.delete("/{node_id}", status_code=204)
def remove_server(
    node_id: Annotated[str, Path(pattern=r"^nd_[0-9a-f]{32}$")],
    request: Request,
    db: Db,
    user: Admin,
) -> Response:
    nodes.remove_node(db, node_id, user.id, client_ip(request), get_settings(request))
    return Response(status_code=204)
