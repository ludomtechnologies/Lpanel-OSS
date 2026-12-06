import re
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, SecretStr, ValidationError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from lpanel.license.service import REPLACEMENT_MESSAGES, LicenseStatus
from lpanel.models import User
from lpanel.routers.dependencies import (
    Db,
    client_ip,
    get_license,
    get_settings,
    require_admin,
)
from lpanel.services import auth
from lpanel.services.audit import audit

router = APIRouter(prefix="/license")
versioned_router = APIRouter(prefix="/license")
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
    key = get_license(request).current_key()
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
    key = get_license(request).current_key()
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


class LicenseReplacement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: SecretStr = Field(min_length=1, max_length=4096)
    current_password: SecretStr = Field(min_length=1, max_length=1024)


def _replacement_audit(
    db: Session, user_id: int, ip: str, key: str, succeeded: bool
) -> None:
    normalized = "".join(c for c in key if not c.isspace() and c != "-").upper()
    body = normalized.removeprefix("LPK").translate(str.maketrans("OIL", "011"))
    suffix = body[-5:] if re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{20}", body) else None
    audit(
        db,
        "license.key_replaced" if succeeded else "license.key_replace_failed",
        "license",
        user_id=user_id,
        ip=ip,
        details={"key_last5": suffix},
    )
    db.commit()


@versioned_router.post("/replace", response_model=LicenseView)
async def replace_license_key(
    data: LicenseReplacement, request: Request, user: AdminUser, db: Db
) -> LicenseView | JSONResponse:
    user_id, ip, password_hash = user.id, client_ip(request), user.password_hash
    key = data.key.get_secret_value()
    try:
        await run_in_threadpool(
            auth.charge_admin_attempt, db, "license_replace", user_id, ip
        )
    except auth.RateLimited:
        code, status, message = (
            "rate_limited",
            429,
            "Too many license replacement attempts. Try again later.",
        )
    else:
        try:
            valid = await run_in_threadpool(
                auth.verify_current_password,
                password_hash,
                data.current_password.get_secret_value(),
            )
        except auth.PasswordHashBusy:
            code, status, message = (
                "reauth_busy",
                503,
                "Password verification is busy. Try again shortly.",
            )
        else:
            if not valid:
                code, status, message = (
                    "invalid_password",
                    403,
                    "The current administrator password is incorrect.",
                )
            else:
                refusal = await get_license(request).replace_key(key)
                if refusal is None:
                    await run_in_threadpool(
                        _replacement_audit, db, user_id, ip, key, True
                    )
                    return await run_in_threadpool(get_license_view, request)
                code = refusal
                status = {
                    "validation_error": 422,
                    "unknown_key": 404,
                    "fingerprint_mismatch": 409,
                    "expired": 402,
                    "suspended": 403,
                    "revoked": 403,
                    "rate_limited": 429,
                    "local_error": 502,
                }.get(code, 503)
                message = REPLACEMENT_MESSAGES[code]
    await run_in_threadpool(_replacement_audit, db, user_id, ip, key, False)
    return JSONResponse({"code": code, "message": message}, status_code=status)
