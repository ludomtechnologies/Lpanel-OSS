from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Response
from fastapi.responses import PlainTextResponse

from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.dependencies import Agent, Client, Db
from lpanel.services import site_error_logs as logs

admin_router = APIRouter(prefix="/sites")
client_router = APIRouter(prefix="/sites")

Kib = Annotated[int, Query(ge=1, le=logs.MAX_KIB)]
Search = Annotated[str, Query(max_length=256)]
PRIVATE_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


async def _read(
    db: Db,
    agent: Agent,
    id: SiteId,
    owner: int | None,
    source: logs.LogSource,
    kib: int,
    level: logs.LogLevel | None,
    search: str,
) -> logs.SiteErrorLog:
    if len(search.encode()) > 256 or any(
        ord(c) < 32 or 127 <= ord(c) <= 159 for c in search
    ):
        raise HTTPException(422, "Invalid log search.")
    with site_errors():
        return await logs.read(db, agent, id, owner, source, kib, level, search)


@admin_router.get("/{id}/error-logs")
async def admin_site_error_logs(
    id: SiteId,
    db: Db,
    agent: Agent,
    response: Response,
    source: logs.LogSource = "nginx",
    kib: Kib = 64,
    level: logs.LogLevel | None = None,
    search: Search = "",
) -> logs.SiteErrorLog:
    response.headers.update(PRIVATE_HEADERS)
    return await _read(db, agent, id, None, source, kib, level, search)


@client_router.get("/{id}/error-logs")
async def client_site_error_logs(
    id: SiteId,
    db: Db,
    agent: Agent,
    user: Client,
    response: Response,
    source: logs.LogSource = "nginx",
    kib: Kib = 64,
    level: logs.LogLevel | None = None,
    search: Search = "",
) -> logs.SiteErrorLog:
    response.headers.update(PRIVATE_HEADERS)
    return await _read(db, agent, id, user.id, source, kib, level, search)


def _attachment(source: logs.LogSource, report: logs.SiteErrorLog) -> PlainTextResponse:
    return PlainTextResponse(
        "".join(f"{entry.text}\n" for entry in report.entries),
        headers={
            **PRIVATE_HEADERS,
            "Content-Disposition": f'attachment; filename="{source}-errors.log"',
        },
    )


@admin_router.get("/{id}/error-logs/download", response_class=PlainTextResponse)
async def admin_download_site_error_logs(
    id: SiteId,
    db: Db,
    agent: Agent,
    source: logs.LogSource = "nginx",
    kib: Kib = 64,
) -> PlainTextResponse:
    return _attachment(source, await _read(db, agent, id, None, source, kib, None, ""))


@client_router.get("/{id}/error-logs/download", response_class=PlainTextResponse)
async def client_download_site_error_logs(
    id: SiteId,
    db: Db,
    agent: Agent,
    user: Client,
    source: logs.LogSource = "nginx",
    kib: Kib = 64,
) -> PlainTextResponse:
    return _attachment(
        source, await _read(db, agent, id, user.id, source, kib, None, "")
    )
