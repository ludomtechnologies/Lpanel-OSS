from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from lpanel.models import User
from lpanel.routers.admin import accounts, databases, sites
from lpanel.routers.auth import UserView
from lpanel.routers.dependencies import Db, require_admin
from lpanel.routers.jobs import JobId, JobView
from lpanel.services.jobs import find_job

router = APIRouter(prefix="/api/admin", tags=["admin"])
router.include_router(accounts.router)
router.include_router(sites.router)
router.include_router(databases.router)


@router.get("/me")
def me(user: Annotated[User, Depends(require_admin)]) -> UserView:
    return UserView.model_validate(user)


@router.get("/jobs/{id}", dependencies=[Depends(require_admin)])
def get_job(id: JobId, db: Db) -> JobView:
    job = find_job(db, id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return JobView.model_validate(job)
