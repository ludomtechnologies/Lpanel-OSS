from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
)

from lpanel.routers.dependencies import Authenticated, Db, client_ip, require_auth_host
from lpanel.services import api_keys
from lpanel.services.api_key_scopes import PERMISSIONS, Access, Area
from lpanel.services.auth import Role


def require_key_owner(current: Authenticated) -> None:
    if current[1].role == "reseller":
        raise HTTPException(403, "API keys are unavailable for resellers.")


router = APIRouter(
    prefix="/api/auth/api-keys",
    tags=["api-keys"],
    dependencies=[Depends(require_key_owner)],
)
AuthHost = Annotated[Role, Depends(require_auth_host)]
KeyId = Annotated[str, Path(pattern=r"^[a-f0-9]{32}$")]


def as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC)


StoredUtc = Annotated[datetime, AfterValidator(as_utc)]


class ApiKeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)
    ]
    scopes: dict[Area, Access] = Field(min_length=1)
    allowed_ips: list[Annotated[str, Field(max_length=64)]] = Field(
        default_factory=list, max_length=20
    )
    expires_at: AwareDatetime


class ApiKeyView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    scopes: dict[Area, Access]
    allowed_ips: list[str]
    created_at: StoredUtc
    expires_at: StoredUtc
    last_used_at: StoredUtc | None


class ApiKeyCreated(BaseModel):
    metadata: ApiKeyView
    token: str = Field(repr=False)


class ApiKeyArea(BaseModel):
    area: Area
    permissions: list[Access]


class ApiKeyInventory(BaseModel):
    areas: list[ApiKeyArea]
    keys: list[ApiKeyView]


@router.get("")
def list_keys(current: Authenticated, role: AuthHost, db: Db) -> ApiKeyInventory:
    return ApiKeyInventory(
        areas=[
            ApiKeyArea(area=area, permissions=sorted(permissions, reverse=True))
            for area, permissions in sorted(PERMISSIONS[role].items())
        ],
        keys=[
            ApiKeyView.model_validate(key)
            for key in api_keys.list_keys(db, current[1], role)
        ],
    )


@router.post("", status_code=201)
def create_key(
    data: ApiKeyCreate, request: Request, current: Authenticated, role: AuthHost, db: Db
) -> ApiKeyCreated:
    try:
        key, token = api_keys.create_key(
            db,
            current[0],
            role,
            client_ip(request),
            name=data.name,
            scopes=data.scopes,
            expires_at=data.expires_at,
            allowed_ips=data.allowed_ips,
        )
    except api_keys.InvalidSession:
        raise HTTPException(401, "Authentication required.") from None
    except api_keys.InvalidKeySettings as error:
        raise HTTPException(422, str(error)) from None
    except api_keys.KeyLimit:
        raise HTTPException(
            409, f"You can have up to {api_keys.MAX_KEYS} active API keys."
        ) from None
    return ApiKeyCreated(metadata=ApiKeyView.model_validate(key), token=token)


@router.delete("/{key_id}", status_code=204)
def revoke_key(
    key_id: KeyId, request: Request, current: Authenticated, role: AuthHost, db: Db
) -> Response:
    if not api_keys.revoke_key(db, current[1], role, key_id, client_ip(request)):
        raise HTTPException(404, "API key not found.")
    return Response(status_code=204)
