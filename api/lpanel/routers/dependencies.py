from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from secrets import compare_digest
from typing import Annotated, Literal, cast

from fastapi import Depends, HTTPException, Request
from fastapi.routing import APIRoute
from pydantic import BaseModel
from sqlalchemy.orm import Session
from starlette.requests import HTTPConnection

from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import db_path
from lpanel.license.service import LicenseService
from lpanel.models import Session as LoginSession
from lpanel.models import User
from lpanel.services import api_keys, auth
from lpanel.services.api_key_scopes import (
    READ_METHODS,
    Access,
    scope_for_route,
)
from lpanel.services.audit import api_key_actor
from lpanel.services.auth import Role

SESSION_COOKIE = "__Host-lpanel-session"
CSRF_COOKIE = "__Host-lpanel-csrf"
CSRF_HEADER = "X-CSRF-Token"


def get_settings(request: HTTPConnection) -> Settings:
    return cast(Settings, request.app.state.settings)


def get_license(request: Request) -> LicenseService:
    return cast(LicenseService, request.app.state.license)


class LicenseRestrictionResponse(BaseModel):
    code: Literal["license_restricted"]
    message: str


def require_license_active(request: Request) -> None:
    get_license(request).require_active()


def get_db(request: Request) -> Iterator[Session]:
    with Session(request.app.state.db, expire_on_commit=False) as db:
        yield db


Db = Annotated[Session, Depends(get_db)]


def get_agent(request: HTTPConnection) -> AgentClient:
    return cast(AgentClient, request.app.state.agent)


Agent = Annotated[AgentClient, Depends(get_agent)]


def get_database_path(request: Request) -> Path:
    return db_path(get_settings(request).db_url)


DatabasePath = Annotated[Path, Depends(get_database_path)]


def has_host(request: HTTPConnection, domain: str) -> bool:
    return bool(domain) and [
        host.lower() for host in request.headers.getlist("host")
    ] == [domain.lower()]


def require_auth_host(request: Request) -> Role:
    settings = get_settings(request)
    if has_host(request, settings.admin_domain):
        return "admin"
    if has_host(request, settings.panel_domain):
        return "client"
    raise HTTPException(403, "This host cannot serve authentication requests.")


def client_ip(request: HTTPConnection) -> str:
    try:
        address = ip_address(request.client.host if request.client else "")
    except ValueError:
        return "unknown"
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_loopback:
        # Local callers can choose among loopback aliases without privileges.
        return "127.0.0.1"
    return str(address)


def check_csrf(request: Request, session_token: str | None = None) -> None:
    headers = request.headers.getlist(CSRF_HEADER)
    if len(headers) != 1 or not valid_csrf(request, headers[0], session_token):
        raise HTTPException(403, "Invalid CSRF token.")


def valid_csrf(request: HTTPConnection, token: str, session_token: str | None) -> bool:
    cookie = request.cookies.get(CSRF_COOKIE)
    return bool(
        cookie
        and compare_digest(cookie.encode(), token.encode())
        and (
            session_token is None
            or compare_digest(cookie.encode(), session_token.encode())
        )
    )


def require_csrf(request: Request) -> None:
    check_csrf(request)


def require_no_pending_session(db: Session, role: Role, token: str | None) -> None:
    if token:
        with db.begin():
            current = auth.find_session_in_transaction(
                db, role, token, include_reseller=True, allow_pending=True
            )
            if current and not auth.full_session(db, *current, auth.utcnow()):
                raise HTTPException(401, "Complete two-factor sign-in first.")


def resolve_session(request: Request, db: Db) -> tuple[LoginSession, User] | None:
    role = require_auth_host(request)
    token = request.cookies.get(SESSION_COOKIE)
    if "authorization" in request.headers:
        require_no_pending_session(db, role, token)
        return None
    if not token:
        raise HTTPException(401, "Authentication required.")
    with db.begin():
        current = auth.find_session_in_transaction(
            db, role, token, include_reseller=True, allow_pending=True
        )
        if current is None:
            raise HTTPException(401, "Authentication required.")
        step = auth.session_two_factor_step(db, *current, auth.utcnow())
        if step:
            raise HTTPException(
                401,
                "Complete two-factor sign-in first.",
                headers={"X-Panel-Two-Factor-Step": step},
            )
    if request.method not in READ_METHODS:
        check_csrf(request, current[0].csrf_token)
    return current


BrowserAuth = Annotated[tuple[LoginSession, User] | None, Depends(resolve_session)]


def require_session(current: BrowserAuth) -> tuple[LoginSession, User]:
    if current is None:
        raise HTTPException(403, "A browser session is required.")
    return current


Authenticated = Annotated[tuple[LoginSession, User], Depends(require_session)]


def require_reseller(current: Authenticated) -> User:
    if current[1].role != "reseller":
        raise HTTPException(403, "Reseller access required.")
    return current[1]


def panel_route_template(request: Request, role: Role) -> str:
    route = request.scope.get("route")
    path = request.scope["path"]
    prefix = f"/api/{role}"
    if isinstance(route, APIRoute) and path.startswith(f"{prefix}/"):
        if route.path_regex.fullmatch(path):
            return route.path_format
        # FastAPI keeps the original template of included child routers.
        if route.path_regex.fullmatch(path.removeprefix(prefix)):
            return prefix + route.path_format
    raise HTTPException(403, "API keys cannot access this operation.")


@dataclass(frozen=True)
class PanelAuthentication:
    user: User
    access: Access
    key_id: str | None = None


def resolve_panel_auth(
    request: Request, db: Db, current: BrowserAuth
) -> PanelAuthentication:
    if current is not None:
        return PanelAuthentication(current[1], "full")
    headers = request.headers.getlist("authorization")

    role = require_auth_host(request)
    template = panel_route_template(request, role)
    area = scope_for_route(role, request.method, template, request.path_params)
    if area is None:
        raise HTTPException(403, "API keys cannot access this operation.")
    if get_settings(request).maintenance:
        raise HTTPException(503, "Panel maintenance in progress.")

    limiters: dict[Role, api_keys.SourceLimiter] = request.app.state.api_key_sources
    try:
        limiters[role].charge(client_ip(request))
        if len(headers) != 1:
            raise api_keys.InvalidKey
        scheme, _, token = headers[0].partition(" ")
        if scheme.lower() != "bearer" or not api_keys.TOKEN_PATTERN.fullmatch(token):
            raise api_keys.InvalidKey
        user, access, key_id = api_keys.authenticate(
            db,
            token,
            role,
            area,
            request.method,
            template,
            request.client.host if request.client else "unknown",
        )
        return PanelAuthentication(user, access, key_id)
    except api_keys.InvalidKey:
        raise HTTPException(
            401, "Invalid API key.", headers={"WWW-Authenticate": "Bearer"}
        ) from None
    except api_keys.PermissionDenied:
        raise HTTPException(403, "This API key has insufficient permissions.") from None
    except api_keys.AuthenticationBusy:
        raise HTTPException(
            503, "API key authentication is busy.", headers={"Retry-After": "1"}
        ) from None
    except api_keys.RateLimited as error:
        raise HTTPException(
            429,
            "API key rate limit reached.",
            headers={"Retry-After": str(error.retry_after)},
        ) from None


async def authenticate_panel(
    request: Request,
    current: Annotated[PanelAuthentication, Depends(resolve_panel_auth)],
) -> AsyncIterator[PanelAuthentication]:
    if current.key_id is not None and request.method not in READ_METHODS:
        # Set attribution in the request's async context before invoking the endpoint.
        with api_key_actor(current.user.id, current.key_id):
            yield current
    else:
        yield current


PanelAuth = Annotated[
    PanelAuthentication, Depends(authenticate_panel, scope="function")
]


def require_user(current: PanelAuth) -> User:
    return current.user


PanelUser = Annotated[User, Depends(require_user)]


def require_admin(user: PanelUser) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Administrator access required.")
    return user


def require_client(user: PanelUser) -> User:
    if user.role != "client":
        raise HTTPException(403, "Client access required.")
    return user


Client = Annotated[User, Depends(require_client)]
