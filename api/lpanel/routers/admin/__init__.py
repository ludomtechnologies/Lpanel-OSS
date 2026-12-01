from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from lpanel.license.service import LicenseStatus
from lpanel.models import User
from lpanel.routers.auth import UserView
from lpanel.routers.dependencies import Db, client_ip, get_license, require_admin
from lpanel.routers.jobs import JobId, JobView
from lpanel.services.audit import audit
from lpanel.services.jobs import find_job

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/me")
def me(user: Annotated[User, Depends(require_admin)]) -> UserView:
    return UserView.model_validate(user)


@router.get("/jobs/{id}", dependencies=[Depends(require_admin)])
def get_job(id: JobId, db: Db) -> JobView:
    job = find_job(db, id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return JobView.model_validate(job)


@router.post("/license/check")
async def check_license(
    request: Request, user: Annotated[User, Depends(require_admin)], db: Db
) -> LicenseStatus:
    def record_attempt() -> None:
        audit(db, "license.check", "license", user_id=user.id, ip=client_ip(request))
        db.commit()

    await run_in_threadpool(record_attempt)
    return await get_license(request).refresh()
