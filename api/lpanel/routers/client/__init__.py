from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from lpanel.models import User
from lpanel.routers.auth import UserView
from lpanel.routers.client import databases
from lpanel.routers.dependencies import Authenticated, Db, require_client
from lpanel.routers.jobs import JobId, JobView
from lpanel.services.jobs import find_job

router = APIRouter(prefix="/api/client", tags=["client"])
router.include_router(databases.router)


class ClientProfileView(BaseModel):
    user: UserView
    csrf_token: str


@router.get("/me")
def me(user: Annotated[User, Depends(require_client)]) -> UserView:
    return UserView.model_validate(user)


@router.get("/profile")
def get_profile(
    current: Authenticated, user: Annotated[User, Depends(require_client)]
) -> ClientProfileView:
    return ClientProfileView(
        user=UserView.model_validate(user), csrf_token=current[0].csrf_token
    )


@router.get("/jobs/{id}")
def get_job(
    id: JobId, user: Annotated[User, Depends(require_client)], db: Db
) -> JobView:
    job = find_job(db, id, owner_user_id=user.id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return JobView.model_validate(job)
