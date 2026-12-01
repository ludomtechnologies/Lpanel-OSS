import re
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, HttpUrl, ValidationError
from starlette.concurrency import run_in_threadpool

from lpanel.license.service import LicenseStatus
from lpanel.models import User
from lpanel.routers.dependencies import (
    Db,
    client_ip,
    get_license,
    get_settings,
    require_admin,
)
from lpanel.services.audit import audit

router = APIRouter(prefix="/license")
AdminUser = Annotated[User, Depends(require_admin)]
CANONICAL_KEY = re.compile(r"LPK-(?:[0-9A-HJKMNP-TV-Z]{5}-){3}([0-9A-HJKMNP-TV-Z]{5})")


class LicenseView(LicenseStatus):
    masked_key: str | None
    account_url: str | None
    token_expires_at: datetime | None


class LicenseKeyView(BaseModel):
    key: str


def _account_url(value: str) -> str | None:
    try:
        url = HttpUrl(value)
    except ValidationError:
        return None
    if url.scheme == "https" and url.username is None and url.password is None:
        return str(url)
    return None


@router.get("")
def get_license_view(request: Request) -> LicenseView:
    config = get_settings(request)
    key = config.license_key.get_secret_value()
    masked_key = None
    if key:
        match = CANONICAL_KEY.fullmatch(key)
        masked_key = "LPK-•••••-•••••-•••••-" + (match[1] if match else "•••••")
    status = get_license(request).status()
    return LicenseView(
        **status.model_dump(),
        token_expires_at=status.token_expires_at,
        masked_key=masked_key,
        account_url=_account_url(config.account_url),
    )


@router.post("/key")
def copy_license_key(request: Request, user: AdminUser, db: Db) -> LicenseKeyView:
    key = get_settings(request).license_key.get_secret_value()
    if not key:
        raise HTTPException(404, "No license key is configured.")
    audit(
        db, "license.key_disclosed", "license", user_id=user.id, ip=client_ip(request)
    )
    db.commit()
    return LicenseKeyView(key=key)


@router.post("/check")
async def check_license(request: Request, user: AdminUser, db: Db) -> LicenseStatus:
    def record_attempt() -> None:
        audit(db, "license.check", "license", user_id=user.id, ip=client_ip(request))
        db.commit()

    await run_in_threadpool(record_attempt)
    return await get_license(request).refresh()
