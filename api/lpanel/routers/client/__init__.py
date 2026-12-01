from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from lpanel.models import User
from lpanel.routers.auth import UserView
from lpanel.routers.client import wordpress
from lpanel.routers.dependencies import Db, require_client
from lpanel.routers.jobs import JobId, JobView
from lpanel.services.jobs import find_job

router = APIRouter(prefix="/api/client", tags=["client"])
router.include_router(wordpress.router)


@router.get("/me")
def me(user: Annotated[User, Depends(require_client)]) -> UserView:
    return UserView.model_validate(user)


@router.get("/jobs/{id}")
def get_job(
    id: JobId, user: Annotated[User, Depends(require_client)], db: Db
) -> JobView:
    job = find_job(db, id, owner_user_id=user.id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return JobView.model_validate(job)
