from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel
from sqlalchemy import select

from lpanel.models import Certificate, Site, User
from lpanel.routers.dependencies import (
    Db,
    LicenseRestrictionResponse,
    client_ip,
    require_admin,
    require_license_active,
)
from lpanel.routers.jobs import JobView
from lpanel.services.ssl import enqueue_issue

router = APIRouter(prefix="/sites")
SiteId = Annotated[int, Path(ge=1, le=2**63 - 1)]


class CertificateView(BaseModel):
    expires_at: datetime | None
    last_error: str | None


class AdminSiteView(BaseModel):
    id: int
    account_id: int
    domain: str
    aliases: list[str]
    php_version: str
    ssl_enabled: bool
    created_at: datetime
    certificate: CertificateView | None


@router.get("/{id}", dependencies=[Depends(require_admin)])
def get_site(id: SiteId, db: Db) -> AdminSiteView:
    row = db.execute(
        select(Site, Certificate).outerjoin(Certificate).where(Site.id == id)
    ).one_or_none()
    if row is None:
        raise HTTPException(404, "Site not found.")
    site, certificate = row
    status = None
    if certificate is not None:
        expires_at = certificate.expires_at
        status = CertificateView(
            expires_at=expires_at.replace(tzinfo=UTC) if expires_at else None,
            last_error=certificate.last_error,
        )
    return AdminSiteView(
        id=site.id,
        account_id=site.account_id,
        domain=site.domain,
        aliases=site.aliases,
        php_version=site.php_version,
        ssl_enabled=site.ssl_enabled,
        created_at=site.created_at,
        certificate=status,
    )


@router.post(
    "/{id}/ssl",
    status_code=202,
    dependencies=[Depends(require_license_active)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def request_ssl(
    id: SiteId, request: Request, db: Db, user: Annotated[User, Depends(require_admin)]
) -> JobView:
    job = enqueue_issue(db, id, user, client_ip(request))
    if job is None:
        raise HTTPException(404, "Site not found.")
    return JobView.model_validate(job)
