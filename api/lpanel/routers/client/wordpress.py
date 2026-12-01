from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict, Field

from lpanel.models import User
from lpanel.routers.dependencies import Db, client_ip, require_client
from lpanel.routers.jobs import JobView
from lpanel.services import wordpress

router = APIRouter(prefix="/sites/{site_id}/wordpress")
SiteId = Annotated[int, Path(ge=1, le=2**63 - 1)]
Client = Annotated[User, Depends(require_client)]


class UpdateTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(
        default="/",
        max_length=201,
        pattern=r"^/(?:[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}(?:/[a-zA-Z0-9][a-zA-Z0-9_-]{0,63})*)?$",
    )


class UpdateSchedule(UpdateTarget):
    schedule: Literal["daily", "weekly"] | None


@router.post("/update", status_code=202)
def update(
    site_id: SiteId, body: UpdateTarget, request: Request, user: Client, db: Db
) -> JobView:
    return _queue(db, site_id, body, request, user, wordpress.UPDATE)


@router.put("/schedule", status_code=202)
def schedule(
    site_id: SiteId, body: UpdateSchedule, request: Request, user: Client, db: Db
) -> JobView:
    return _queue(db, site_id, body, request, user, wordpress.SET_SCHEDULE)


def _queue(
    db: Db, site_id: int, body: UpdateTarget, request: Request, user: User, kind: str
) -> JobView:
    try:
        job = wordpress.queue(
            db, site_id, user.id, client_ip(request), kind, body.model_dump()
        )
    except wordpress.QueueLimitReached as exc:
        raise HTTPException(
            429, "A WordPress job of this kind is already pending."
        ) from exc
    if job is None:
        raise HTTPException(404, "Site not found.")
    return JobView.model_validate(job)
