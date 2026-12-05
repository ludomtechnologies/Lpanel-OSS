from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from lpanel.models import User
from lpanel.routers.dependencies import Db, client_ip, require_admin
from lpanel.services import quick_apps
from lpanel.services.quick_apps import AppSettings, AppSettingsInput, QuickApp

router = APIRouter(prefix="/apps")


@router.get("", response_model_exclude_defaults=True)
def app_settings(db: Db) -> list[AppSettings]:
    return quick_apps.read_settings(db)


@router.put("/{app}", response_model_exclude_defaults=True)
def set_app_settings(
    app: QuickApp,
    body: AppSettingsInput,
    request: Request,
    db: Db,
    user: Annotated[User, Depends(require_admin)],
) -> AppSettings:
    try:
        return quick_apps.save_settings(db, app, body, user.id, client_ip(request))
    except quick_apps.InvalidVersion as error:
        raise HTTPException(422, str(error)) from None
