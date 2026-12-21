from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from lpanel.agent import (
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentNotFoundError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.config import Settings
from lpanel.models import Certificate, Site, User
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_admin,
    require_license_active,
)
from lpanel.routers.jobs import JobView
from lpanel.services import accounts, sites
from lpanel.services.ssl import enqueue_issue

router = APIRouter(prefix="/sites")
SiteId = Annotated[int, Path(ge=1, le=2**63 - 1)]
Admin = Annotated[User, Depends(require_admin)]
PanelSettings = Annotated[Settings, Depends(get_settings)]


class SiteAliases(BaseModel):
    model_config = ConfigDict(extra="forbid")

    aliases: list[str]
    pointers: list[str] | None = Field(
        default=None, description="Parked domains to retain. Defaults to retaining all."
    )


class SitePhp(BaseModel):
    model_config = ConfigDict(extra="forbid")

    php_version: str = Field(
        description="PHP-FPM version shared by every site on the account."
    )


class SiteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: int = Field(strict=True, ge=1, le=2**63 - 1)
    domain: str
    aliases: list[str] = Field(default_factory=list)
    php_version: str | None = Field(
        default=None,
        description="Defaults to the account's pool or the server default.",
    )


class DomainAssignment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: int = Field(strict=True, ge=1, le=2**63 - 1)
    domain: str
    approved: bool = Field(strict=True)


class CertificateView(BaseModel):
    expires_at: datetime | None
    last_error: str | None


class AdminSiteView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: int
    domain: str
    aliases: list[str]
    pointers: list[str]
    php_version: str
    ssl_enabled: bool
    pending_action: (
        Literal["create", "delete", "set_php", "set_aliases", "configure_page_cache"]
        | None
    ) = Field(
        description="Repeat the pending operation with the same values or reconcile it."
    )
    created_at: datetime
    certificate: CertificateView | None = None


def site_view(site: Site, certificate: Certificate | None = None) -> AdminSiteView:
    view = AdminSiteView.model_validate(site, from_attributes=True)
    if certificate is not None:
        expires_at = certificate.expires_at
        view.certificate = CertificateView(
            expires_at=expires_at.replace(tzinfo=UTC) if expires_at else None,
            last_error=certificate.last_error,
        )
    return view


def site_certificate(db: Db, site_id: int) -> Certificate | None:
    return db.scalar(select(Certificate).where(Certificate.site_id == site_id))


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
    except sites.SiteDomainUnassigned as error:
        raise HTTPException(403, str(error)) from None
    except AgentConnectionError:
        raise HTTPException(503, "The agent is unavailable.") from None
    except AgentTimeoutError:
        raise HTTPException(504, "The agent call timed out.") from None
    except AgentError:
        raise HTTPException(
            502, "The agent could not complete the site operation."
        ) from None


@router.get("", dependencies=[Depends(require_admin)])
def list_sites(db: Db) -> list[AdminSiteView]:
    rows = db.execute(
        select(Site, Certificate).outerjoin(Certificate).order_by(Site.id)
    )
    return [site_view(site, certificate) for site, certificate in rows]


@router.put("/domain-assignments", status_code=204)
def set_domain_assignment(
    data: DomainAssignment,
    request: Request,
    user: Admin,
    db: Db,
    settings: PanelSettings,
) -> Response:
    """Grant or revoke client provisioning for an exact domain vetted by an administrator."""
    with site_errors():
        sites.set_domain_assignment(
            db,
            settings=settings,
            account_id=data.account_id,
            domain=data.domain,
            approved=data.approved,
            user_id=user.id,
            ip=client_ip(request),
        )
    return Response(status_code=204)


@router.get("/{id}", dependencies=[Depends(require_admin)])
def get_site(id: SiteId, db: Db) -> AdminSiteView:
    with site_errors():
        row = db.execute(
            select(Site, Certificate).outerjoin(Certificate).where(Site.id == id)
        ).one_or_none()
        if row is None:
            raise sites.SiteNotFound("Site not found.")
        return site_view(*row)


@router.post(
    "",
    status_code=201,
    dependencies=[Depends(require_license_active)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def create_site(
    data: SiteCreate,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    settings: PanelSettings,
) -> AdminSiteView:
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
        return site_view(site)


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
) -> AdminSiteView:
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
        return site_view(site, site_certificate(db, site.id))


@router.post("/{id}/reconcile")
def reconcile_site(
    id: SiteId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> AdminSiteView | None:
    with site_errors():
        site = sites.reconcile(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
        return (
            site_view(site, site_certificate(db, site.id)) if site is not None else None
        )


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
) -> AdminSiteView:
    with site_errors():
        site = sites.set_aliases(
            db,
            agent,
            id,
            database_path=database_path,
            settings=settings,
            aliases=data.aliases,
            pointers=data.pointers,
            user_id=user.id,
            ip=client_ip(request),
        )
        return site_view(site, site_certificate(db, site.id))


@router.post(
    "/{id}/ssl",
    status_code=202,
    dependencies=[Depends(require_license_active)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def request_ssl(id: SiteId, request: Request, db: Db, user: Admin) -> JobView:
    job = enqueue_issue(db, id, user, client_ip(request))
    if job is None:
        raise HTTPException(404, "Site not found.")
    return JobView.model_validate(job)
