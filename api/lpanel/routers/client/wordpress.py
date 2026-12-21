from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict, Field

from lpanel.routers.account_errors import account_errors
from lpanel.routers.client.resources import RATE_LIMITED, client_budget_errors
from lpanel.routers.dependencies import (
    Agent,
    Client,
    Db,
    LicenseRestrictionResponse,
    PanelAuth,
    client_ip,
    get_license,
    require_license_active,
)
from lpanel.services import appinstall, sites, wordpress
from lpanel.services.quick_apps import (
    AppUpdateJob,
    WordPressInstallationId,
    WordPressTarget,
)

router = APIRouter(prefix="/sites/{site_id}/wordpress")
SiteId = Annotated[int, Path(ge=1, le=2**63 - 1)]
Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")]


class WordPressSimpleAction(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["prepare", "update_core", "disable_native_updates"]


class WordPressObjectCacheAction(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["object_cache_enable", "object_cache_disable", "object_cache_flush"]


class WordPressExtensionAction(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["install", "update", "activate"]
    kind: Literal["plugin", "theme"]
    slug: Slug


class WordPressDeactivatePlugin(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["deactivate"]
    slug: Slug


class WordPressCoreAutoUpdates(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["core_auto_updates"]
    mode: wordpress.CoreAutoUpdateMode


class WordPressExtensionAutoUpdates(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["auto_updates"]
    kind: Literal["plugin", "theme"]
    slug: Slug
    enabled: bool


class WordPressManagementRequest(WordPressTarget):
    change: Annotated[
        WordPressSimpleAction
        | WordPressObjectCacheAction
        | WordPressExtensionAction
        | WordPressDeactivatePlugin
        | WordPressCoreAutoUpdates
        | WordPressExtensionAutoUpdates,
        Field(discriminator="action"),
    ]


@router.post(
    "/copy",
    status_code=202,
    responses={402: {"model": LicenseRestrictionResponse}, 429: RATE_LIMITED},
)
def copy(
    site_id: SiteId,
    body: appinstall.WordPressCopyRequest,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
) -> AppUpdateJob:
    try:
        with account_errors(), client_budget_errors():
            job = appinstall.queue_wordpress_copy(
                db,
                agent,
                site_id,
                user.id,
                client_ip(request),
                body,
                lambda: require_license_active(request),
            )
    except appinstall.SiteNotFound:
        raise HTTPException(404, "Site not found.") from None
    return AppUpdateJob(id=str(job.id))


@router.get("/{installation_id}", responses={429: RATE_LIMITED})
async def inspect(
    site_id: SiteId,
    installation_id: WordPressInstallationId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
) -> wordpress.WordPressInventory:
    with client_budget_errors():
        inventory = await wordpress.inspect(
            db,
            agent,
            site_id,
            user.id,
            installation_id,
            request.app.state.wordpress_reads,
        )
    if inventory is None:
        raise HTTPException(404, "Active site not found.")
    return inventory


@router.post(
    "",
    status_code=202,
    responses={402: {"model": LicenseRestrictionResponse}, 429: RATE_LIMITED},
)
def manage(
    site_id: SiteId,
    body: WordPressManagementRequest,
    request: Request,
    user: Client,
    db: Db,
    actor: PanelAuth,
) -> AppUpdateJob:
    if actor.key_id is not None and body.change.action not in (
        "update_core",
        "core_auto_updates",
    ):
        raise HTTPException(403, "API keys cannot access this operation.")
    try:
        with client_budget_errors():
            job = wordpress.queue(
                db,
                site_id,
                user.id,
                client_ip(request),
                wordpress.MANAGE,
                body.model_dump(),
                active=True,
                require_active_license=(
                    get_license(request).require_active
                    if body.change.action
                    in ("prepare", "install", "object_cache_enable")
                    else None
                ),
            )
    except sites.SiteConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except wordpress.QueueLimitReached as exc:
        raise HTTPException(429, "A WordPress change is already pending.") from exc
    if job is None:
        raise HTTPException(404, "Active site not found.")
    return AppUpdateJob(id=str(job.id))
