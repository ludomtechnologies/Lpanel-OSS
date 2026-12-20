from contextlib import ExitStack

from fastapi import APIRouter, HTTPException, Request, Response

from lpanel.db import write_transaction
from lpanel.routers.dependencies import (
    Authenticated,
    DatabasePath,
    Db,
    client_ip,
    get_settings,
)
from lpanel.services import notifications as bus

router = APIRouter(prefix="/notifications")


@router.get("")
def preferences(
    db: Db, current: Authenticated, request: Request, response: Response
) -> bus.PreferencesView:
    response.headers["Cache-Control"] = "no-store"
    return bus.preference_view(db, current[1], get_settings(request).admin_email)


@router.put("")
def change_preferences(
    value: bus.PreferencesEdit,
    db: Db,
    database_path: DatabasePath,
    current: Authenticated,
    request: Request,
    response: Response,
) -> bus.PreferencesView:
    settings = get_settings(request)
    user = current[1]
    try:
        with ExitStack() as locks:
            for channel in ("telegram", "webhook"):
                if channel in value.model_fields_set:
                    locks.enter_context(
                        bus.channel_lock(database_path, user.id, channel)
                    )
            with write_transaction(db):
                bus.save_preferences(
                    db,
                    user,
                    value,
                    settings.secret_key.get_secret_value(),
                    client_ip(request),
                )
    except bus.ChannelBusy:
        raise HTTPException(
            409, "A notification delivery is in progress. Retry shortly."
        ) from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    response.headers["Cache-Control"] = "no-store"
    return bus.preference_view(db, user, settings.admin_email)


@router.get("/deliveries")
def deliveries(
    db: Db,
    current: Authenticated,
    response: Response,
    before: bus.BeforeDelivery | None = None,
) -> bus.DeliveryPage:
    response.headers["Cache-Control"] = "no-store"
    return bus.delivery_page(db, current[1], before)


admin_defaults_router = APIRouter(prefix="/notifications/defaults")


@admin_defaults_router.get("")
def defaults(db: Db, _current: Authenticated) -> bus.Defaults:
    return bus.defaults(db)


@admin_defaults_router.put("")
def change_defaults(
    value: bus.Defaults, db: Db, current: Authenticated, request: Request
) -> bus.Defaults:
    user_id = current[1].id
    with write_transaction(db):
        return bus.save_defaults(db, value, user_id, client_ip(request))
