from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from lpanel.models import User
from lpanel.routers.dependencies import (
    DatabasePath,
    Db,
    client_ip,
    require_admin,
)
from lpanel.services import phpmyadmin

router = APIRouter(prefix="/tools/phpmyadmin")
Admin = Annotated[User, Depends(require_admin)]


class PhpMyAdminSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auto_update: StrictBool


class PhpMyAdminUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(max_length=32, pattern=f"^{phpmyadmin.VERSION_PATTERN}$")


class PhpMyAdminUpdateAccepted(BaseModel):
    job_id: str


@router.get("")
def phpmyadmin_status(db: Db) -> phpmyadmin.PhpMyAdminStatus:
    return phpmyadmin.status(db)


@router.patch("/settings", status_code=204)
def phpmyadmin_settings(
    body: PhpMyAdminSettings, db: Db, path: DatabasePath, user: Admin, request: Request
) -> None:
    with phpmyadmin.operation_lock(path):
        phpmyadmin.set_auto_update(db, body.auto_update, user.id, client_ip(request))


@router.post("/check", status_code=204)
def phpmyadmin_check(db: Db, path: DatabasePath, user: Admin, request: Request) -> None:
    with phpmyadmin.operation_lock(path):
        phpmyadmin.check(db, user.id, client_ip(request))


@router.post("/update", status_code=202)
def phpmyadmin_update(
    body: PhpMyAdminUpdateRequest,
    db: Db,
    path: DatabasePath,
    user: Admin,
    request: Request,
) -> PhpMyAdminUpdateAccepted:
    with phpmyadmin.operation_lock(path):
        job_id = phpmyadmin.enqueue_update(
            db, body.version, user.id, client_ip(request)
        )
    return PhpMyAdminUpdateAccepted(job_id=job_id)
