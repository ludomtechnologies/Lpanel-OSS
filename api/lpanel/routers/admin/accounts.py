from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from lpanel.agent import (
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentNotFoundError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.models import Account, User
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_admin,
    require_license_active,
)
from lpanel.services import accounts, database_quota
from lpanel.services.database_quota import DatabaseQuotaView

router = APIRouter(prefix="/accounts")
AccountId = Annotated[int, Path(ge=1, le=2**63 - 1)]
ReferenceId = Annotated[int, Field(strict=True, ge=1, le=2**63 - 1)]
Admin = Annotated[User, Depends(require_admin)]


class AccountCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner_user_id: ReferenceId
    plan_id: ReferenceId
    username: str = Field(pattern=accounts.USERNAME_PATTERN)


class AccountUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: ReferenceId = Field(
        description=(
            "Assigns the panel plan. Disk usage monitoring uses its quota. "
            "The filesystem quota is set at provisioning."
        )
    )


class AccountView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_user_id: int
    plan_id: int
    username: str
    status: Literal["active", "suspended", "deleting"] = Field(
        validation_alias="lifecycle_status"
    )
    created_at: datetime
    database_quota: DatabaseQuotaView | None = None


class DiskQuotaSummary(BaseModel):
    over_quota_accounts: int


@contextmanager
def account_errors() -> Iterator[None]:
    try:
        yield
    except (accounts.AccountNotFound, AgentNotFoundError) as error:
        raise HTTPException(404, str(error)) from None
    except (accounts.AccountConflict, AgentConflictError) as error:
        raise HTTPException(409, str(error)) from None
    except (accounts.AccountValidationError, AgentValidationError) as error:
        raise HTTPException(422, str(error)) from None
    except AgentConnectionError:
        raise HTTPException(503, "The agent is unavailable.") from None
    except AgentTimeoutError:
        raise HTTPException(504, "The agent call timed out.") from None
    except AgentError:
        raise HTTPException(
            502, "The agent could not complete the account operation."
        ) from None


@router.get("", dependencies=[Depends(require_admin)])
def list_accounts(db: Db) -> list[AccountView]:
    return [
        AccountView.model_validate(account) for account in accounts.list_accounts(db)
    ]


@router.get("/disk-quota-summary", dependencies=[Depends(require_admin)])
def disk_quota_summary(db: Db) -> DiskQuotaSummary:
    count = db.scalars(
        select(func.count())
        .select_from(Account)
        .where(
            Account.deletion_pending.is_(False),
            Account.database_quota["status"].as_string() == "over_quota",
        )
    ).one()
    return DiskQuotaSummary(over_quota_accounts=count)


@router.get("/{id}", dependencies=[Depends(require_admin)])
def get_account(id: AccountId, db: Db) -> AccountView:
    with account_errors():
        return AccountView.model_validate(accounts.get(db, id))


@router.post("/{id}/database-quota/refresh")
def refresh_database_quota(
    id: AccountId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> database_quota.DatabaseQuotaView:
    with account_errors():
        return database_quota.refresh(
            db,
            agent,
            database_path,
            id,
            admin_email=get_settings(request).admin_email,
            user_id=user.id,
            ip=client_ip(request),
        )


@router.post(
    "",
    status_code=201,
    dependencies=[Depends(require_license_active)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def create_account(
    data: AccountCreate,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> AccountView:
    with account_errors():
        account = accounts.create(
            db,
            agent,
            database_path=database_path,
            owner_user_id=data.owner_user_id,
            plan_id=data.plan_id,
            username=data.username,
            user_id=user.id,
            ip=client_ip(request),
        )
        return AccountView.model_validate(account)


@router.patch("/{id}")
def update_account(
    id: AccountId,
    data: AccountUpdate,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> AccountView:
    with account_errors():
        account = accounts.update(
            db,
            id,
            agent=agent,
            database_path=database_path,
            plan_id=data.plan_id,
            user_id=user.id,
            ip=client_ip(request),
        )
        return AccountView.model_validate(account)


@router.delete("/{id}", status_code=204)
def delete_account(
    id: AccountId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with account_errors():
        accounts.delete(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
    return Response(status_code=204)


@router.post("/{id}/suspend")
def suspend_account(
    id: AccountId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> AccountView:
    with account_errors():
        account = accounts.suspend(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
        return AccountView.model_validate(account)


@router.post("/{id}/unsuspend")
def unsuspend_account(
    id: AccountId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> AccountView:
    with account_errors():
        account = accounts.unsuspend(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
        return AccountView.model_validate(account)
