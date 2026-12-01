from typing import Annotated, cast

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from lpanel.middleware import PMA_EXCHANGE_PATH
from lpanel.routers.admin.databases import DatabaseId, database_errors
from lpanel.routers.dependencies import (
    Agent,
    Authenticated,
    DatabasePath,
    Db,
    client_ip,
    require_admin,
    require_client,
)
from lpanel.services import phpmyadmin

router = APIRouter()


class PhpMyAdminLaunch(BaseModel):
    token: str


@router.post(
    "/api/admin/databases/{id}/phpmyadmin",
    dependencies=[Depends(require_admin)],
    tags=["admin"],
)
@router.post(
    "/api/client/databases/{id}/phpmyadmin",
    dependencies=[Depends(require_client)],
    tags=["client"],
)
def launch(
    id: DatabaseId, request: Request, current: Authenticated, db: Db
) -> PhpMyAdminLaunch:
    limiter = cast(phpmyadmin.LaunchLimiter, request.app.state.phpmyadmin_launches)
    if not phpmyadmin.installed():
        raise HTTPException(503, "phpMyAdmin is not installed.")
    try:
        with database_errors():
            return PhpMyAdminLaunch(
                token=phpmyadmin.issue(db, current, id, client_ip(request), limiter)
            )
    except phpmyadmin.LaunchRateLimited as error:
        raise HTTPException(
            429,
            "Too many phpMyAdmin launch attempts.",
            headers={"Retry-After": str(error.retry_after)},
        ) from None


@router.get("/api/internal/phpmyadmin/session", include_in_schema=False)
def authorize(current: Authenticated) -> Response:
    session, user = current
    return Response(
        status_code=204,
        headers={
            "X-Lpanel-Pma-Session": phpmyadmin.session_binding(session),
            "X-Lpanel-Pma-User": str(user.id),
        },
    )


class ExchangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: Annotated[str, Field(pattern=phpmyadmin.TOKEN_PATTERN)]


@router.post(PMA_EXCHANGE_PATH, include_in_schema=False)
def exchange(
    data: ExchangeRequest,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> phpmyadmin.TemporaryLogin:
    try:
        with database_errors():
            return phpmyadmin.exchange(db, agent, database_path, data.token)
    except phpmyadmin.InvalidToken:
        raise HTTPException(404, "Invalid or expired phpMyAdmin token.") from None
