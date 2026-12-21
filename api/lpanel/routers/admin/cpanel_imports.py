from collections.abc import AsyncIterable
from contextlib import aclosing
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from starlette.requests import ClientDisconnect

from lpanel.db import write_transaction
from lpanel.models import Job, User
from lpanel.routers.dependencies import (
    Authenticated,
    Db,
    client_ip,
    require_admin,
    require_license_active,
)
from lpanel.routers.jobs import JobId, JobView
from lpanel.services import cpanel_imports as imports
from lpanel.services import cpanel_intake as intake
from lpanel.services.audit import audit

router = APIRouter(prefix="/cpanel-imports")
Admin = Annotated[User, Depends(require_admin)]


def require_browser_admin(session: Authenticated) -> User:
    return require_admin(session[1])


BrowserAdmin = Annotated[User, Depends(require_browser_admin)]
ArchiveName = Annotated[str, Field(pattern=intake.FILENAME)]


class ArchiveReference(BaseModel):
    archive: imports.ArchiveId


class LocalArchive(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: ArchiveName


async def _store(
    request: Request,
    user: User,
    db: Db,
    filename: str,
    chunks: AsyncIterable[bytes],
    declared_size: int | None = None,
) -> ArchiveReference:
    ip = client_ip(request)

    def record(archive: str, size: int) -> None:
        with write_transaction(db):
            audit(
                db,
                "cpanel.archive_received",
                f"cpanel:{archive}",
                user_id=user.id,
                ip=ip,
                details={"filename": filename, "size": size},
            )

    def record_expiry(archive: str, size: int) -> None:
        with write_transaction(db):
            audit(
                db,
                "cpanel.archive_expiry_requested",
                f"cpanel:{archive}",
                user_id=user.id,
                ip=ip,
                details={"size": size},
                dispatch=True,
            )

    try:
        return ArchiveReference(
            archive=await intake.store(
                filename, chunks, record, record_expiry, declared_size
            )
        )
    except intake.ArchiveTooLarge as exc:
        raise HTTPException(413, str(exc)) from exc
    except intake.IntakeError as exc:
        raise HTTPException(409, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(507, "The cPanel archive could not be stored.") from exc
    except ClientDisconnect as exc:
        raise HTTPException(400, "The cPanel upload was interrupted.") from exc


@router.post(
    "/archives",
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {
                    "schema": {"type": "string", "format": "binary"}
                }
            },
        }
    },
)
async def upload(
    request: Request,
    db: Db,
    user: BrowserAdmin,
    filename: Annotated[str, Header(alias="X-Archive-Name", pattern=intake.FILENAME)],
) -> ArchiveReference:
    if request.headers.getlist("content-type") != ["application/octet-stream"]:
        raise HTTPException(415, "Expected application/octet-stream.")
    lengths = request.headers.getlist("content-length")
    size = None
    if lengths:
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            raise HTTPException(400, "Invalid content length.")
        try:
            size = int(lengths[0])
        except ValueError:
            raise HTTPException(400, "Invalid content length.") from None
    return await _store(request, user, db, filename, request.stream(), size)


@router.post("/archives/local", status_code=201)
async def select_local(
    request: Request,
    data: LocalArchive,
    db: Db,
    user: Admin,
) -> ArchiveReference:
    async with aclosing(intake.local_archive(data.filename)) as chunks:
        return await _store(request, user, db, data.filename, chunks)


@router.post("/previews", status_code=202)
def preview(
    data: imports.PreviewRequest, request: Request, db: Db, user: Admin
) -> JobView:
    try:
        return JobView.model_validate(
            imports.request_preview(db, data, user.id, client_ip(request))
        )
    except intake.IntakeError as exc:
        raise HTTPException(404, str(exc)) from exc


@router.get("")
def list_previews(db: Db) -> list[imports.ImportView]:
    rows = db.scalars(
        select(Job).where(Job.kind == imports.PREVIEW).order_by(Job.id.desc()).limit(30)
    )
    return [imports.view(db, row) for row in rows]


@router.post(
    "/{id}/run", status_code=202, dependencies=[Depends(require_license_active)]
)
def start(
    id: JobId,
    request: Request,
    db: Db,
    user: Admin,
    data: imports.StartRequest | None = None,
) -> JobView:
    try:
        return JobView.model_validate(
            imports.start(
                db,
                id,
                user.id,
                client_ip(request),
                data.acknowledge_apache if data else None,
            )
        )
    except (imports.ImportConflict, intake.IntakeError) as exc:
        raise HTTPException(409, str(exc)) from exc
