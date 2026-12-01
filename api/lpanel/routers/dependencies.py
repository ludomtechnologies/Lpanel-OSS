from collections.abc import Iterator
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from secrets import compare_digest
from typing import Annotated, Literal, cast

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import db_path
from lpanel.license.service import LicenseService
from lpanel.models import Session as LoginSession
from lpanel.models import User
from lpanel.services.auth import Role, find_session

SESSION_COOKIE = "__Host-lpanel-session"
CSRF_COOKIE = "__Host-lpanel-csrf"
CSRF_HEADER = "X-CSRF-Token"


def get_settings(request: Request) -> Settings:
    return cast(Settings, request.app.state.settings)


def get_license(request: Request) -> LicenseService:
    return cast(LicenseService, request.app.state.license)


class LicenseRestricted(Exception):
    pass


class LicenseRestrictionResponse(BaseModel):
    code: Literal["license_restricted"]
    message: str


def require_license_active(request: Request) -> None:
    status = get_license(request).status()
    if status.state == "restricted":
        raise LicenseRestricted(status.message)


def get_db(request: Request) -> Iterator[Session]:
    with Session(request.app.state.db, expire_on_commit=False) as db:
        yield db


Db = Annotated[Session, Depends(get_db)]


def get_agent(request: Request) -> AgentClient:
    return cast(AgentClient, request.app.state.agent)


Agent = Annotated[AgentClient, Depends(get_agent)]


def get_database_path(request: Request) -> Path:
    return db_path(get_settings(request).db_url)


DatabasePath = Annotated[Path, Depends(get_database_path)]


def has_host(request: Request, domain: str) -> bool:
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


def client_ip(request: Request) -> str:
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
    cookie = request.cookies.get(CSRF_COOKIE)
    headers = request.headers.getlist(CSRF_HEADER)
    if (
        not cookie
        or len(headers) != 1
        or not compare_digest(cookie.encode(), headers[0].encode())
        or (
            session_token is not None
            and not compare_digest(cookie.encode(), session_token.encode())
        )
    ):
        raise HTTPException(403, "Invalid CSRF token.")


def require_csrf(request: Request) -> None:
    check_csrf(request)


def require_session(request: Request, db: Db) -> tuple[LoginSession, User]:
    role = require_auth_host(request)
    current = find_session(db, role, request.cookies.get(SESSION_COOKIE))
    if current is None:
        raise HTTPException(401, "Authentication required.")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        check_csrf(request, current[0].csrf_token)
    return current


Authenticated = Annotated[tuple[LoginSession, User], Depends(require_session)]


def require_admin(current: Authenticated) -> User:
    if current[1].role != "admin":
        raise HTTPException(403, "Administrator access required.")
    return current[1]


def require_client(current: Authenticated) -> User:
    if current[1].role != "client":
        raise HTTPException(403, "Client access required.")
    return current[1]


Client = Annotated[User, Depends(require_client)]
