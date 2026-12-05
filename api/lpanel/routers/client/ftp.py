from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Request, Response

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
from lpanel.services import accounts, auth, ftp

router = APIRouter(prefix="/accounts/{id}/ftp")
FtpName = Annotated[str, Path(pattern=r"^[a-z][a-z0-9-]{0,23}$", max_length=24)]


@contextmanager
def ftp_errors() -> Iterator[None]:
    with site_errors(), client_budget_errors():
        try:
            yield
        except accounts.AccountValidationError as error:
            raise HTTPException(422, str(error)) from None
        except auth.PasswordHashBusy:
            raise password_hash_busy() from None


@router.get("")
def list_ftp(
    id: AccountId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> ftp.FtpListView:
    with ftp_errors():
        return ftp.list_logins(
            db, agent, database_path, id, user.id, get_settings(request).mail_host
        )


def save(
    id: int,
    name: str,
    body: ftp.FtpInput,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    action: Literal["create", "update"],
) -> ftp.FtpLogin:
    with ftp_errors():
        result = ftp.mutate(
            db,
            agent,
            database_path,
            id,
            user.id,
            client_ip(request),
            action,
            name,
            body,
        )
        assert result is not None
        return result


@router.post(
    "", status_code=201, responses={402: {"model": LicenseRestrictionResponse}}
)
def create_ftp(
    id: AccountId,
    body: ftp.FtpCreate,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> ftp.FtpLogin:
    require_license_active(request)
    return save(id, body.name, body, request, user, db, agent, database_path, "create")


@router.put("/{name}")
def update_ftp(
    id: AccountId,
    name: FtpName,
    body: ftp.FtpInput,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> ftp.FtpLogin:
    return save(id, name, body, request, user, db, agent, database_path, "update")


@router.delete("/{name}", status_code=204)
def delete_ftp(
    id: AccountId,
    name: FtpName,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with ftp_errors():
        ftp.mutate(
            db, agent, database_path, id, user.id, client_ip(request), "delete", name
        )
    return Response(status_code=204)
