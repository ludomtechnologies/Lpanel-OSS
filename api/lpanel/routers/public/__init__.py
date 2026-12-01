import re
from secrets import token_urlsafe
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel

from lpanel.models import PanelSetting
from lpanel.routers.auth import set_auth_cookie, too_many_attempts
from lpanel.routers.dependencies import (
    CSRF_COOKIE,
    CSRF_HEADER,
    Db,
    LicenseRestrictionResponse,
    check_csrf,
    client_ip,
    get_settings,
    has_host,
    require_license_active,
)
from lpanel.routers.plans import PublicPlanView
from lpanel.services import auth, plans, signup

router = APIRouter(prefix="/api/public", tags=["public"])


class PublicSiteView(BaseModel):
    brand_name: str
    logo_url: str | None
    panel_url: str | None
    signups_open: bool
    csrf_token: str | None


@router.get("/plans")
def list_plans(db: Db) -> list[PublicPlanView]:
    return [
        PublicPlanView.model_validate(plan)
        for plan in plans.list_plans(db, public_only=True)
    ]


@router.get("/plans/{slug}")
def get_plan(slug: str, db: Db) -> PublicPlanView:
    plan = plans.find_public_plan(db, slug)
    if plan is None:
        raise HTTPException(404, "Plan not found.")
    return PublicPlanView.model_validate(plan)


@router.get("/site")
def get_site(request: Request, response: Response, db: Db) -> PublicSiteView:
    settings = get_settings(request)
    with db.begin():
        signups_open = signup.signups_open(db)
        logo = db.get(PanelSetting, "logo_url")
    token = None
    if signups_open and has_host(request, settings.landing_domain):
        existing = request.cookies.get(CSRF_COOKIE, "")
        token = (
            existing
            if re.fullmatch(r"[A-Za-z0-9_-]{43}", existing)
            else token_urlsafe(32)
        )
        set_auth_cookie(response, CSRF_COOKIE, token)
    return PublicSiteView(
        brand_name=settings.brand_name,
        logo_url=logo.value
        if logo is not None and isinstance(logo.value, str)
        else None,
        panel_url=f"https://{settings.panel_domain}/"
        if settings.panel_domain
        else None,
        signups_open=signups_open,
        csrf_token=token,
    )


def require_signup_access(request: Request, db: Db) -> None:
    content_types = request.headers.getlist("content-type")
    if (
        len(content_types) != 1
        or content_types[0].partition(";")[0].strip().lower() != "application/json"
    ):
        raise HTTPException(415, "Signup requires application/json.")
    if not has_host(request, get_settings(request).landing_domain):
        raise HTTPException(403, "Signup requires the landing host.")
    with db.begin():
        if not signup.signups_open(db):
            raise HTTPException(403, "Signups are currently closed.")
    check_csrf(request)
    require_license_active(request)


@router.post(
    "/signup",
    status_code=202,
    response_class=Response,
    dependencies=[Depends(require_signup_access)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def register(
    data: signup.SignupRequest,
    request: Request,
    db: Db,
    _csrf_token: Annotated[str, Header(alias=CSRF_HEADER)],
) -> Response:
    try:
        signup.signup(db, get_settings(request), data, client_ip(request))
    except signup.SignupsClosed:
        raise HTTPException(403, "Signups are currently closed.") from None
    except signup.SignupPlanUnavailable:
        raise HTTPException(404, "Plan not found.") from None
    except signup.SignupUnavailable:
        raise HTTPException(503, "Signup is currently unavailable.") from None
    except signup.InvalidSignup:
        raise HTTPException(422, "Invalid signup details.") from None
    except auth.RateLimited:
        raise too_many_attempts() from None
    return Response(status_code=202)
