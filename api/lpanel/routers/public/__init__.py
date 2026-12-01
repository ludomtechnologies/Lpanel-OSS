from fastapi import APIRouter, HTTPException, Request

from lpanel.routers.dependencies import Db, get_settings
from lpanel.routers.plans import PublicPlanView
from lpanel.services import plans, site_settings

router = APIRouter(prefix="/api/public", tags=["public"])


class PublicSiteView(site_settings.SiteSettingsView):
    panel_url: str | None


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
def get_site(request: Request, db: Db) -> PublicSiteView:
    settings = get_settings(request)
    site = site_settings.read_public_settings(db, settings)
    return PublicSiteView(
        **site.model_dump(),
        panel_url=f"https://{settings.panel_domain}/"
        if settings.panel_domain
        else None,
    )
