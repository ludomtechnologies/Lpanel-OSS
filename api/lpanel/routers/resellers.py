from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select

from lpanel.models import Reseller, User
from lpanel.routers.admin.pagination import BeforeId, Page, page
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    client_ip,
    get_settings,
    require_admin,
    require_license_active,
    require_reseller,
)
from lpanel.services import orders, php_versions, plans, resellers

admin_router = APIRouter(prefix="/resellers")
router = APIRouter(
    prefix="/api/reseller", tags=["reseller"], dependencies=[Depends(require_reseller)]
)
AdminUser = Annotated[User, Depends(require_admin)]
ResellerUser = Annotated[User, Depends(require_reseller)]
ResourceId = Annotated[int, Path(ge=1, le=2**63 - 1)]
Email = Annotated[
    str,
    StringConstraints(min_length=1, max_length=254),
    AfterValidator(orders.signup_email),
]
LicenseCheck = Depends(require_license_active)


class Invitation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: resellers.Name
    email: Email


class ResellerInvitation(Invitation):
    privileges: resellers.ResellerPrivileges


class ManagedUserView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    email: str
    status: resellers.Status
    email_verified_at: datetime | None


class ResellerView(ManagedUserView):
    privileges: resellers.ResellerPrivileges
    revision: int

    @classmethod
    def from_user(cls, user: User, allocation: Reseller) -> "ResellerView":
        return cls(
            **ManagedUserView.model_validate(user).model_dump(),
            revision=allocation.revision,
            privileges=resellers.ResellerPrivileges.model_validate(
                allocation, from_attributes=True
            ),
        )


class ResellerPlanView(BaseModel):
    php_allowed_versions: list[str] | None = None
    php_default_version: str | None = None

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(coerce_numbers_to_str=True)
    revision: int
    name: str
    description: str
    price_cents: int
    currency: str
    period: plans.PlanPeriod
    disk_mb: int
    bandwidth_gb: int
    inode_limit: int | None
    dedicated_ips: int
    max_sites: int
    max_databases: int


@contextmanager
def reseller_errors() -> Iterator[None]:
    try:
        yield
    except resellers.ResellerNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except resellers.ResellerForbidden as exc:
        raise HTTPException(403, str(exc)) from exc
    except (resellers.ResellerConflict, plans.PlanConflict) as exc:
        raise HTTPException(409, str(exc)) from exc
    except resellers.InvitationsUnavailable as exc:
        raise HTTPException(503, str(exc)) from exc


@admin_router.get("")
def list_resellers(db: Db, before_id: BeforeId | None = None) -> Page[ResellerView]:
    allocations = (
        select(User)
        .join(Reseller, Reseller.user_id == User.id)
        .where(User.role == "reseller")
    )
    return page(
        db,
        allocations,
        User.id,
        before_id,
        lambda user: ResellerView.from_user(user, resellers.allocation(db, user.id)),
    )


@admin_router.post(
    "", status_code=202, response_class=Response, dependencies=[LicenseCheck]
)
def invite_reseller(
    data: ResellerInvitation, request: Request, db: Db, actor: AdminUser
) -> None:
    with reseller_errors():
        resellers.invite_reseller(
            db,
            get_settings(request),
            data.email,
            data.name,
            data.privileges,
            actor.id,
            client_ip(request),
        )


@admin_router.put("/{id}")
def edit_reseller(
    id: ResourceId,
    data: resellers.ResellerEdit,
    request: Request,
    db: Db,
    actor: AdminUser,
) -> ResellerView:
    with reseller_errors():
        user, allocation = resellers.update_reseller(
            db, id, data, actor.id, client_ip(request)
        )
    return ResellerView.from_user(user, allocation)


@router.get("/privileges")
def privileges(user: ResellerUser, db: Db) -> resellers.ResellerPrivileges:
    with reseller_errors():
        return resellers.ResellerPrivileges.model_validate(
            resellers.allocation(db, user.id), from_attributes=True
        )


@router.get("/allocation")
def account_allocation(user: ResellerUser, db: Db) -> resellers.AccountAllocation:
    return resellers.allocated_capacity(db, user.id)


@router.get("/clients")
def list_clients(user: ResellerUser, db: Db) -> list[ManagedUserView]:
    return [
        ManagedUserView.model_validate(client)
        for client in resellers.list_clients(db, user.id)
    ]


@router.post(
    "/clients", status_code=202, response_class=Response, dependencies=[LicenseCheck]
)
def invite_client(
    data: Invitation, request: Request, db: Db, user: ResellerUser
) -> None:
    with reseller_errors():
        resellers.invite_client(
            db,
            get_settings(request),
            user.id,
            data.email,
            data.name,
            client_ip(request),
        )


@router.put("/clients/{id}")
def edit_client(
    id: ResourceId,
    data: resellers.UserEdit,
    request: Request,
    db: Db,
    user: ResellerUser,
) -> ManagedUserView:
    with reseller_errors():
        client = resellers.update_client(db, user.id, id, data, client_ip(request))
    return ManagedUserView.model_validate(client)


@router.get("/plans")
def list_plans(user: ResellerUser, db: Db) -> list[ResellerPlanView]:
    return [
        ResellerPlanView.model_validate(plan)
        for plan in plans.list_plans(db, reseller_id=user.id)
    ]


@router.get("/plans/php-versions")
async def plan_php_versions(
    db: Db, user: ResellerUser, agent: Agent
) -> php_versions.SitePhpVersions:
    with reseller_errors(), db.begin():
        allocation = resellers.require_management(db, user.id, "plans")
        allowed = set(allocation.php_allowed_versions or ())
    catalog = await php_versions.site_versions(agent)
    eligible = [
        version for version in catalog.versions if not allowed or version in allowed
    ]
    return php_versions.SitePhpVersions(
        versions=eligible,
        default_version=catalog.default_version
        if catalog.default_version in eligible
        else None,
    )


@router.post("/plans", status_code=201, dependencies=[LicenseCheck])
def create_plan(
    data: plans.ResellerPlanFields,
    request: Request,
    db: Db,
    user: ResellerUser,
    agent: Agent,
) -> ResellerPlanView:
    with reseller_errors():
        plan = plans.create_plan(db, data, user.id, client_ip(request), agent=agent)
    return ResellerPlanView.model_validate(plan)


@router.put("/plans/{id}")
def update_plan(
    id: ResourceId,
    data: plans.ResellerPlanUpdate,
    request: Request,
    db: Db,
    user: ResellerUser,
    agent: Agent,
    database_path: DatabasePath,
) -> ResellerPlanView:
    with reseller_errors():
        plan = plans.update_plan(
            db,
            id,
            data,
            user.id,
            client_ip(request),
            agent=agent,
            database_path=database_path,
        )
    if plan is None:
        raise HTTPException(404, "Plan not found.")
    return ResellerPlanView.model_validate(plan)


@router.delete("/plans/{id}", status_code=204)
def delete_plan(id: ResourceId, request: Request, db: Db, user: ResellerUser) -> None:
    with reseller_errors():
        deleted = plans.delete_plan(db, id, user.id, client_ip(request), delegated=True)
    if not deleted:
        raise HTTPException(404, "Plan not found.")
