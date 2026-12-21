from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, Response

from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.client.resources import client_budget_errors
from lpanel.routers.dependencies import (
    Agent,
    Authenticated,
    Client,
    DatabasePath,
    Db,
    client_ip,
    get_settings,
)
from lpanel.services import page_cache, sites

admin_router = APIRouter(prefix="/sites/{id}/page-cache")
client_router = APIRouter(prefix="/sites/{id}/page-cache")
local_router = APIRouter(prefix="/api/internal/page-cache", include_in_schema=False)
PLUGIN = Path(__file__).with_name("page_cache_mu.php")


def _require_stack(request: Request) -> None:
    if get_settings(request).web_stack != "fpm":
        raise HTTPException(409, "Page cache requires nginx with PHP-FPM.")


@admin_router.get("")
def admin_status(id: SiteId, request: Request, db: Db) -> page_cache.PageCacheView:
    with site_errors():
        return page_cache.view(db, get_settings(request), id, None)


@client_router.get("")
def client_status(
    id: SiteId, request: Request, db: Db, user: Client
) -> page_cache.PageCacheView:
    with site_errors():
        return page_cache.view(db, get_settings(request), id, user.id)


@admin_router.put("")
def admin_configure(
    id: SiteId,
    body: page_cache.PageCacheSettings,
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    current: Authenticated,
) -> page_cache.PageCacheView:
    _require_stack(request)
    with site_errors():
        sites.configure_page_cache(
            db,
            agent,
            database_path,
            id,
            enabled=body.enabled,
            wordpress=body.wordpress,
            user_id=current[1].id,
            owner_user_id=None,
            ip=client_ip(request),
        )
        return page_cache.view(db, get_settings(request), id, None)


@client_router.put("")
def client_configure(
    id: SiteId,
    body: page_cache.PageCacheSettings,
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    user: Client,
) -> page_cache.PageCacheView:
    _require_stack(request)
    with site_errors(), client_budget_errors():
        sites.configure_page_cache(
            db,
            agent,
            database_path,
            id,
            enabled=body.enabled,
            wordpress=body.wordpress,
            user_id=user.id,
            owner_user_id=user.id,
            ip=client_ip(request),
        )
        return page_cache.view(db, get_settings(request), id, user.id)


@admin_router.post("/purge", status_code=204)
def admin_purge(
    id: SiteId,
    body: page_cache.PageCachePurge,
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    current: Authenticated,
) -> None:
    _require_stack(request)
    with site_errors():
        page_cache.purge(
            db,
            agent,
            database_path,
            id,
            body.url,
            actor_id=current[1].id,
            owner_user_id=None,
            ip=client_ip(request),
        )


@client_router.post("/purge", status_code=204)
def client_purge(
    id: SiteId,
    body: page_cache.PageCachePurge,
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    user: Client,
) -> None:
    _require_stack(request)
    with site_errors(), client_budget_errors():
        page_cache.purge(
            db,
            agent,
            database_path,
            id,
            body.url,
            actor_id=user.id,
            owner_user_id=user.id,
            ip=client_ip(request),
        )


def _helper(id: int, request: Request, db: Db, owner: int | None) -> Response:
    settings = get_settings(request)
    with site_errors():
        token = page_cache.wordpress_helper_token(db, settings, id, owner)
    if token is None:
        raise HTTPException(503, "The WordPress purge endpoint is unavailable.")
    plugin = (
        PLUGIN.read_text()
        .replace("__LPANEL_SITE_ID__", str(id))
        .replace("__LPANEL_PURGE_TOKEN__", token)
    )
    return Response(
        plugin,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="lpanel-page-cache.php"',
            "Cache-Control": "no-store",
        },
    )


@admin_router.get("/wordpress-helper", response_class=Response)
def admin_helper(
    id: SiteId, request: Request, db: Db, _current: Authenticated
) -> Response:
    return _helper(id, request, db, None)


@client_router.get("/wordpress-helper", response_class=Response)
def client_helper(id: SiteId, request: Request, db: Db, user: Client) -> Response:
    return _helper(id, request, db, user.id)


@local_router.post("/purge", status_code=204)
def wordpress_purge(
    body: page_cache.WordPressPurge,
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> None:
    if not getattr(request.state, "page_cache_local", False):
        raise HTTPException(404, "Not found.")
    supplied = request.headers.getlist("authorization")
    if len(supplied) != 1:
        raise HTTPException(403, "Invalid purge credential.")
    _require_stack(request)
    with site_errors(), client_budget_errors():
        try:
            page_cache.purge_from_wordpress(
                db,
                agent,
                database_path,
                get_settings(request),
                body,
                supplied[0],
                client_ip(request),
            )
        except page_cache.InvalidWordPressCredential:
            raise HTTPException(403, "Invalid purge credential.") from None
