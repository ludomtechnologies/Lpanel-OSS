from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

from fastapi import APIRouter, Path, Request, Response

from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.admin.sites import site_errors
from lpanel.routers.auth import password_hash_busy
from lpanel.routers.client.resources import client_budget_errors
from lpanel.routers.dependencies import (
    Agent,
    Client,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_license_active,
)
from lpanel.services import auth, webdav

router = APIRouter(prefix="/accounts/{id}/webdav")
DavName = Annotated[str, Path(pattern=webdav.NAME_PATTERN, max_length=24)]


@contextmanager
def webdav_errors() -> Iterator[None]:
    with site_errors(), client_budget_errors():
        try:
            yield
        except auth.PasswordHashBusy:
            raise password_hash_busy() from None


@router.get("")
def list_webdav(
    id: AccountId, user: Client, db: Db, request: Request, response: Response
) -> webdav.WebdavList:
    with webdav_errors():
        response.headers["Cache-Control"] = "no-store"
        return webdav.list_logins(db, id, user.id, get_settings(request).secret_key)


@router.post(
    "", status_code=201, responses={402: {"model": LicenseRestrictionResponse}}
)
def create_webdav(
    id: AccountId,
    data: webdav.WebdavCreate,
    request: Request,
    response: Response,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> webdav.WebdavLoginView:
    require_license_active(request)
    with webdav_errors():
        response.headers["Cache-Control"] = "no-store"
        return webdav.create(
            db,
            agent,
            database_path,
            id,
            user.id,
            client_ip(request),
            data,
            get_settings(request).secret_key,
        )


@router.put("/{name}")
def update_webdav(
    id: AccountId,
    name: DavName,
    data: webdav.WebdavEdit,
    request: Request,
    response: Response,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> webdav.WebdavLoginView:
    with webdav_errors():
        response.headers["Cache-Control"] = "no-store"
        result = webdav.change(
            db,
            agent,
            database_path,
            id,
            user.id,
            client_ip(request),
            name,
            data,
            get_settings(request).secret_key,
        )
    assert result is not None
    return result


@router.delete("/{name}", status_code=204)
def delete_webdav(
    id: AccountId,
    name: DavName,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with webdav_errors():
        webdav.change(
            db,
            agent,
            database_path,
            id,
            user.id,
            client_ip(request),
            name,
            None,
            get_settings(request).secret_key,
        )
    return Response(status_code=204)
