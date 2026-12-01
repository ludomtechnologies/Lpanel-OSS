from typing import Annotated

from fastapi import APIRouter, Depends

from lpanel.models import User
from lpanel.routers.auth import UserView
from lpanel.routers.dependencies import require_admin

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/me")
def me(user: Annotated[User, Depends(require_admin)]) -> UserView:
    return UserView.model_validate(user)
