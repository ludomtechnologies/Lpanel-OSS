from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from lpanel.models import User
from lpanel.routers.dependencies import Db, client_ip, get_settings, require_admin
from lpanel.services import site_settings
from lpanel.services.site_settings import AdminSiteSettingsView, SiteSettingsInput

router = APIRouter(prefix="/settings")


@router.get("")
def get_site_settings(request: Request, db: Db) -> AdminSiteSettingsView:
    return site_settings.read_site_settings(db, get_settings(request))


@router.put("", responses={409: {"description": "The settings revision is stale."}})
def update_site_settings(
    data: SiteSettingsInput,
    request: Request,
    db: Db,
    user: Annotated[User, Depends(require_admin)],
) -> AdminSiteSettingsView:
    try:
        return site_settings.save_site_settings(
            db, data, get_settings(request), user.id, client_ip(request)
        )
    except site_settings.SiteSettingsConflict:
        raise HTTPException(
            409, "Settings changed. Reload them and try again."
        ) from None
