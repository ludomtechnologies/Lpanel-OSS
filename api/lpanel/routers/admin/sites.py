from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from lpanel.agent import (
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentNotFoundError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.config import Settings
from lpanel.models import User
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    client_ip,
    get_settings,
    require_admin,
)
from lpanel.services import accounts, sites

router = APIRouter(prefix="/sites")
SiteId = Annotated[int, Path(ge=1, le=2**63 - 1)]
Admin = Annotated[User, Depends(require_admin)]
PanelSettings = Annotated[Settings, Depends(get_settings)]


class SiteAliases(BaseModel):
    model_config = ConfigDict(extra="forbid")

    aliases: list[str]


class SitePhp(BaseModel):
    model_config = ConfigDict(extra="forbid")

    php_version: str = Field(
        description="PHP-FPM version shared by every site on the account."
    )


class SiteCreate(SiteAliases, SitePhp):
    account_id: int = Field(strict=True, ge=1, le=2**63 - 1)
    domain: str
    aliases: list[str] = Field(default_factory=list)


class SiteView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: int
    domain: str
    aliases: list[str]
    php_version: str
    ssl_enabled: bool
    pending_action: Literal["create", "delete", "set_php", "set_aliases"] | None = (
        Field(
            description="Repeat the pending operation with the same values or reconcile it."
        )
    )
    created_at: datetime


@contextmanager
def site_errors() -> Iterator[None]:
    try:
        yield
    except (sites.SiteNotFound, accounts.AccountNotFound, AgentNotFoundError) as error:
        raise HTTPException(404, str(error)) from None
    except (sites.SiteConflict, accounts.AccountConflict, AgentConflictError) as error:
        raise HTTPException(409, str(error)) from None
    except (sites.SiteValidationError, AgentValidationError) as error:
        raise HTTPException(422, str(error)) from None
    except AgentConnectionError:
        raise HTTPException(503, "The agent is unavailable.") from None
    except AgentTimeoutError:
        raise HTTPException(504, "The agent call timed out.") from None
    except AgentError:
        raise HTTPException(
            502, "The agent could not complete the site operation."
        ) from None


@router.get("", dependencies=[Depends(require_admin)])
def list_sites(db: Db) -> list[SiteView]:
    return [SiteView.model_validate(site) for site in sites.list_sites(db)]


@router.get("/{id}", dependencies=[Depends(require_admin)])
def get_site(id: SiteId, db: Db) -> SiteView:
    with site_errors():
        return SiteView.model_validate(sites.get(db, id))


@router.post("", status_code=201)
def create_site(
    data: SiteCreate,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    settings: PanelSettings,
) -> SiteView:
    with site_errors():
        site = sites.create(
            db,
            agent,
            database_path=database_path,
            settings=settings,
            account_id=data.account_id,
            domain=data.domain,
            aliases=data.aliases,
            php_version=data.php_version,
            user_id=user.id,
            ip=client_ip(request),
        )
        return SiteView.model_validate(site)


@router.delete("/{id}", status_code=204)
def delete_site(
    id: SiteId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with site_errors():
        sites.delete(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
    return Response(status_code=204)


@router.patch("/{id}/php")
def set_php(
    id: SiteId,
    data: SitePhp,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> SiteView:
    with site_errors():
        site = sites.set_php(
            db,
            agent,
            id,
            database_path=database_path,
            php_version=data.php_version,
            user_id=user.id,
            ip=client_ip(request),
        )
        return SiteView.model_validate(site)


@router.post("/{id}/reconcile")
def reconcile_site(
    id: SiteId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> SiteView | None:
    with site_errors():
        site = sites.reconcile(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
        return SiteView.model_validate(site) if site is not None else None


@router.patch("/{id}/aliases")
def set_aliases(
    id: SiteId,
    data: SiteAliases,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    settings: PanelSettings,
) -> SiteView:
    with site_errors():
        site = sites.set_aliases(
            db,
            agent,
            id,
            database_path=database_path,
            settings=settings,
            aliases=data.aliases,
            user_id=user.id,
            ip=client_ip(request),
        )
        return SiteView.model_validate(site)
