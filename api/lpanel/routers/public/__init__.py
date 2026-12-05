from secrets import token_urlsafe
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from starlette.responses import HTMLResponse

from lpanel.routers.auth import set_auth_cookie, too_many_attempts
from lpanel.routers.dependencies import (
    CSRF_COOKIE,
    CSRF_HEADER,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_license,
    get_settings,
    has_host,
    require_csrf,
    require_license_active,
)
from lpanel.routers.plans import PublicPlanDetailView, PublicPlanView
from lpanel.services import (
    auth,
    mailer,
    orders,
    plans,
    site_settings,
    sites,
    storefront,
)
from lpanel.services.plans import Slug

router = APIRouter(prefix="/api/public", tags=["public"])


class PublicSiteView(site_settings.SiteSettingsView):
    panel_url: str | None
    csrf_token: str | None


class SignupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=128)
    email: str = Field(min_length=1, max_length=254)
    # Older landing pages may still send this field.
    password: SecretStr | None = Field(default=None, min_length=1, max_length=1024)
    plan_slug: Slug
    plan_revision: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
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


@router.get("/plans/{slug}", response_model_exclude_unset=True)
def get_plan(slug: str, request: Request, db: Db) -> PublicPlanDetailView:
    plan = plans.find_public_plan(db, slug)
    if plan is None:
        raise HTTPException(404, "Plan not found.")
    secret = get_settings(request).secret_key.get_secret_value()
    detail = PublicPlanDetailView(**PublicPlanView.model_validate(plan).model_dump())
    if secret:
        detail.signup_revision = plans.PlanSnapshot.model_validate(
            plan
        ).signup_revision(secret)
    return detail


@router.get("/site")
def get_site(request: Request, response: Response, db: Db) -> PublicSiteView:
    settings = get_settings(request)
    site = site_settings.read_public_settings(db, settings)
    signups_open = (
        site.signups_open
        and has_host(request, settings.landing_domain)
        and get_license(request).status().state != "restricted"
    )
    token = None
    if signups_open:
        token = request.cookies.get(CSRF_COOKIE) or token_urlsafe(32)
        set_auth_cookie(response, CSRF_COOKIE, token)
    slug = site.featured_plan_slug
    public_values = site.model_dump(exclude={"signups_open", "featured_plan_slug"})
    return PublicSiteView(
        **public_values,
        featured_plan_slug=slug if slug and plans.find_public_plan(db, slug) else None,
        panel_url=f"https://{settings.panel_domain}/"
        if settings.panel_domain
        else None,
        signups_open=signups_open,
        csrf_token=token,
    )


@router.api_route(
    "/storefront",
    methods=["GET", "HEAD"],
    response_class=HTMLResponse,
    include_in_schema=False,
)
def get_storefront(request: Request, db: Db) -> HTMLResponse:
    settings = get_settings(request)
    if not has_host(request, settings.landing_domain):
        raise HTTPException(404)
    try:
        page = storefront.storefront_html(
            site_settings.read_public_settings(db, settings), settings
        )
    except FileNotFoundError:
        raise HTTPException(404) from None
    return HTMLResponse(page)


@router.post(
    "/signup",
    status_code=202,
    response_class=Response,
    responses={402: {"model": LicenseRestrictionResponse}},
    dependencies=[Depends(require_csrf)],
)
def signup(
    data: SignupRequest,
    request: Request,
    db: Db,
    _csrf_header: Annotated[str, Header(alias=CSRF_HEADER)],
) -> Response:
    settings = get_settings(request)
    if not has_host(request, settings.landing_domain):
        raise HTTPException(403, "Signups are closed on this host.")
    require_license_active(request)
    if not settings.smtp_from.strip():
        raise HTTPException(
            503, "Signup email is unavailable because no sender is configured."
        )
    try:
        mailer.validate_relay(settings)
    except mailer.RelayConfigError:
        raise HTTPException(503, "Signup email is unavailable.") from None
    if not settings.secret_key.get_secret_value() or not settings.panel_domain:
        raise HTTPException(503, "Email verification is unavailable.")
    try:
        orders.signup(
            db,
            settings,
            name=data.name,
            email=data.email,
            plan_slug=data.plan_slug,
            plan_revision=data.plan_revision,
            domain=data.primary_domain,
            honeypot=data.honeypot,
            ip=client_ip(request),
        )
    except auth.RateLimited:
        raise too_many_attempts() from None
    except orders.OrderNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except orders.OrderConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except sites.SiteValidationError as exc:
        raise HTTPException(422, str(exc)) from None
    return Response(status_code=202)
