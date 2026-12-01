from secrets import token_urlsafe
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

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
from lpanel.services import auth, orders, plans, sites
from lpanel.services.plans import Slug

router = APIRouter(prefix="/api/public", tags=["public"])


class PublicSiteView(BaseModel):
    brand_name: str
    panel_url: str | None
    signups_open: bool
    csrf_token: str | None


class SignupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=128)
    email: str = Field(min_length=1, max_length=254)
    # Older landing pages may still send this field.
    password: SecretStr | None = Field(default=None, min_length=1, max_length=1024)
    plan_slug: Slug
    primary_domain: str = Field(min_length=1, max_length=253)
    honeypot: str = Field(default="", max_length=1024)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return orders.signup_email(value)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value or not value.isprintable():
            raise ValueError("Enter a name using printable characters.")
        return value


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
def get_site(request: Request, response: Response) -> PublicSiteView:
    settings = get_settings(request)
    signups_open = settings.signups_open and has_host(request, settings.landing_domain)
    token = None
    if signups_open:
        token = request.cookies.get(CSRF_COOKIE) or token_urlsafe(32)
        set_auth_cookie(response, CSRF_COOKIE, token)
    response.headers["Cache-Control"] = "no-store"
    return PublicSiteView(
        brand_name=settings.brand_name,
        panel_url=f"https://{settings.panel_domain}/"
        if settings.panel_domain
        else None,
        signups_open=signups_open,
        csrf_token=token,
    )


@router.post(
    "/signup",
    status_code=202,
    response_class=Response,
    responses={402: {"model": LicenseRestrictionResponse}},
)
def signup(
    data: SignupRequest,
    request: Request,
    db: Db,
    csrf_header: Annotated[str | None, Header(alias=CSRF_HEADER)] = None,
) -> Response:
    settings = get_settings(request)
    if not has_host(request, settings.landing_domain) or not settings.signups_open:
        raise HTTPException(403, "Signups are closed on this host.")
    if not csrf_header:
        raise HTTPException(403, "Invalid CSRF token.")
    check_csrf(request)
    require_license_active(request)
    if not settings.secret_key.get_secret_value() or not settings.panel_domain:
        raise HTTPException(503, "Email verification is unavailable.")
    try:
        orders.signup(
            db,
            settings,
            name=data.name,
            email=data.email,
            plan_slug=data.plan_slug,
            domain=data.primary_domain,
            honeypot=data.honeypot,
            ip=client_ip(request),
        )
    except auth.RateLimited:
        raise too_many_attempts() from None
    except orders.OrderNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except sites.SiteValidationError as exc:
        raise HTTPException(422, str(exc)) from None
    return Response(status_code=202)
