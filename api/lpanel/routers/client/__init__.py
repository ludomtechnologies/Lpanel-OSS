from typing import Annotated

from fastapi import APIRouter, Depends

from lpanel.models import User
from lpanel.routers.auth import UserView
from lpanel.routers.dependencies import require_client

router = APIRouter(prefix="/api/client", tags=["client"])


@router.get("/me")
def me(user: Annotated[User, Depends(require_client)]) -> UserView:
    return UserView.model_validate(user)
