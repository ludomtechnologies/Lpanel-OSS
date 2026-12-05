from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select

from lpanel.models import Account, AccountBackupSchedule, User
from lpanel.routers.account_errors import account_errors
from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.dependencies import (
    Agent,
    Db,
    client_ip,
    get_settings,
    require_admin,
)
from lpanel.services import backup_targets, backups

router = APIRouter(prefix="/backups")
Admin = Annotated[User, Depends(require_admin)]


@router.get("/database-restore-status")
async def database_restore_status(agent: Agent) -> backups.DatabaseRestoreStatus:
    with account_errors():
        return await backups.database_restore_status(agent)


@router.get("/schedules")
def list_schedules(db: Db) -> list[backups.ScheduleView]:
    rows = db.execute(
        select(Account, AccountBackupSchedule)
        .outerjoin(
            AccountBackupSchedule, AccountBackupSchedule.account_id == Account.id
        )
        .where(Account.deletion_pending.is_(False))
        .order_by(Account.username)
    )
    return [backups.schedule_view(account, schedule) for account, schedule in rows]


@router.put("/schedules/{account_id}")
def set_schedule(
    account_id: AccountId,
    config: backups.ScheduleInput,
    request: Request,
    db: Db,
    admin: Admin,
) -> backups.ScheduleView:
    with account_errors():
        return backups.set_schedule(
            db, account_id, config, admin.id, client_ip(request)
        )


@router.get("/target")
def get_target(request: Request, db: Db) -> backup_targets.TargetLocation | None:
    try:
        return backups.remote_target_view(
            db, get_settings(request).secret_key.get_secret_value()
        )
    except backups.BackupConflict as error:
        raise HTTPException(409, str(error)) from None


@router.put("/target")
def set_target(
    config: backup_targets.TargetConfig,
    request: Request,
    db: Db,
    admin: Admin,
) -> backup_targets.TargetLocation:
    try:
        backups.set_remote(
            db,
            config,
            get_settings(request).secret_key.get_secret_value(),
            admin.id,
            client_ip(request),
        )
    except backups.BackupConflict as error:
        raise HTTPException(409, str(error)) from None
    return backup_targets.location(config)


@router.delete("/target", status_code=204)
def delete_target(request: Request, db: Db, admin: Admin) -> None:
    backups.set_remote(
        db,
        None,
        get_settings(request).secret_key.get_secret_value(),
        admin.id,
        client_ip(request),
    )
