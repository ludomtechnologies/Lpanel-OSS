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
ArchiveName = Annotated[str, Field(pattern=intake.FILENAME)]


class ArchiveReference(BaseModel):
    archive: imports.ArchiveId


class LocalArchive(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: ArchiveName


async def _store(
    request: Request, user: User, db: Db, filename: str, chunks: AsyncIterable[bytes]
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
            archive=await intake.store(filename, chunks, record, record_expiry)
        )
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
    user: Admin,
    filename: Annotated[str, Header(alias="X-Archive-Name", pattern=intake.FILENAME)],
) -> ArchiveReference:
    return await _store(request, user, db, filename, request.stream())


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
def start(id: JobId, request: Request, db: Db, user: Admin) -> JobView:
    try:
        return JobView.model_validate(
            imports.start(db, id, user.id, client_ip(request))
        )
    except (imports.ImportConflict, intake.IntakeError) as exc:
        raise HTTPException(409, str(exc)) from exc
