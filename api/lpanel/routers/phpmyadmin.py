from typing import Annotated, cast

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from lpanel.middleware import PMA_EXCHANGE_PATH
from lpanel.models import Session as LoginSession
from lpanel.routers.admin.databases import DatabaseId, database_errors
from lpanel.routers.dependencies import (
    SESSION_COOKIE,
    Agent,
    Authenticated,
    DatabasePath,
    Db,
    client_ip,
    get_settings,
    has_host,
    require_admin,
    require_client,
    require_no_pending_session,
)
from lpanel.services import auth, phpmyadmin

router = APIRouter()


class PhpMyAdminLaunch(BaseModel):
    token: str
    url: str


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
    panel_domain = get_settings(request).panel_domain
    if not panel_domain:
        raise HTTPException(503, "The client panel domain is not configured.")
    try:
        with database_errors():
            token = phpmyadmin.issue(db, current, id, client_ip(request), limiter)
            return PhpMyAdminLaunch(
                token=token,
                url=f"https://{panel_domain}/phpmyadmin/lpanel-signon.php?t={token}",
            )
    except phpmyadmin.LaunchRateLimited as error:
        raise HTTPException(
            429,
            "Too many phpMyAdmin launch attempts.",
            headers={"Retry-After": str(error.retry_after)},
        ) from None


def _authorized(session: LoginSession, *, admin_launch: bool = False) -> Response:
    headers = {
        "X-Lpanel-Pma-Session": phpmyadmin.session_binding(session),
        "X-Lpanel-Pma-User": str(session.user_id),
    }
    if admin_launch:
        headers["X-Lpanel-Pma-Admin-Launch"] = "1"
    return Response(status_code=204, headers=headers)


@router.get("/api/internal/phpmyadmin/session", include_in_schema=False)
def authorize(request: Request, db: Db) -> Response:
    if not has_host(request, get_settings(request).panel_domain):
        raise HTTPException(403, "Client panel host required.")
    browser_token = request.cookies.get(SESSION_COOKIE)
    require_no_pending_session(db, "client", browser_token)
    kind = request.headers.get("X-Lpanel-Pma-Entry")
    if kind == "lpanel-signon.php":
        token = request.headers.get("X-Lpanel-Pma-Launch", "")
        session = phpmyadmin.admin_launch_session(db, token)
        if session is not None:
            return _authorized(session, admin_launch=True)
    elif grant := request.cookies.get(phpmyadmin.ADMIN_GRANT_COOKIE):
        session = phpmyadmin.admin_grant_session(db, grant)
        if session is None:
            raise HTTPException(401, "phpMyAdmin login expired.")
        return _authorized(session)
    current = auth.find_session(db, "client", browser_token)
    if current is None:
        raise HTTPException(401, "Authentication required.")
    return _authorized(current[0])


class ExchangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: Annotated[str, Field(pattern=phpmyadmin.TOKEN_PATTERN)]


@router.post(
    PMA_EXCHANGE_PATH, include_in_schema=False, response_model_exclude_none=True
)
def exchange(
    data: ExchangeRequest,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> phpmyadmin.ExchangeLogin:
    try:
        with database_errors():
            return phpmyadmin.exchange(db, agent, database_path, data.token)
    except phpmyadmin.InvalidToken:
        raise HTTPException(404, "Invalid or expired phpMyAdmin token.") from None
