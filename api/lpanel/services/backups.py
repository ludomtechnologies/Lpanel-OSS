from __future__ import annotations

import asyncio
import fcntl
import logging
import os
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from stat import S_ISREG
from threading import Lock
from typing import Annotated, BinaryIO, Literal, Self
from uuid import uuid4

from cryptography.fernet import Fernet, InvalidToken
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    SecretStr,
    ValidationError,
    model_validator,
)
from sqlalchemy import ColumnElement, Engine, case, func, literal, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.models import (
    Account,
    AccountBackup,
    AccountBackupSchedule,
    Database,
    DatabaseEngine,
    Job,
    Plan,
    Setting,
    Site,
)
from lpanel.services import accounts, backup_targets
from lpanel.services.audit import audit
from lpanel.services.jobs import JobOutcome, enqueue, run_db_operation

KIND = "account.backup"
STORAGE_DIR = Path("/var/lib/lpanel-backups")
DEFAULT_KEEP = 3
POLL_INTERVAL = 30.0
REMOTE_POLL_INTERVAL = 2.0
REMOTE_TIMEOUT = 15 * 60.0
# The agent's five-minute work budget plus time for cleanup and the reply.
BACKUP_RPC_TIMEOUT = 5 * 60 + 40
PERIODS = {"daily": timedelta(days=1), "weekly": timedelta(weeks=1)}
PENDING = ("queued", "running")
logger = logging.getLogger(__name__)

Frequency = Literal["disabled", "daily", "weekly"]
RemoteStatus = Literal["disabled", "pending", "uploaded", "failed"]
BackupId = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]


class ArchiveNotFound(Exception):
    pass


class BackupConflict(Exception):
    pass


class ScheduleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    frequency: Frequency
    keep: int = Field(ge=1, le=30)


class ScheduleView(ScheduleInput):
    account_id: str
    username: str
    next_run_at: datetime | None


class SavedDatabase(BaseModel):
    engine: DatabaseEngine = "mariadb"
    id: str = Field(coerce_numbers_to_str=True, pattern=r"^[1-9][0-9]{0,18}$")
    name: str
    restore_unsupported_reason: str | None = None
    restore_storage_warning: str | None = None


class ArchiveView(BaseModel):
    id: BackupId
    job_id: str
    created_at: datetime
    status: Literal["queued", "running", "ok", "failed"]
    size_bytes: int | None
    databases: list[SavedDatabase]
    remote_status: RemoteStatus


class BackupAccountView(BaseModel):
    id: str
    username: str
    available: bool
    active: bool
    backups: list[ArchiveView]


class DatabaseRestoreStatus(BaseModel):
    datadir: str = Field(min_length=1)
    reason: Annotated[str, Field(min_length=1)] | None


async def database_restore_status(agent: AgentClient) -> DatabaseRestoreStatus:
    reply = await agent.call("backup.database_restore_status", response_timeout=5)
    try:
        return DatabaseRestoreStatus.model_validate(reply)
    except ValidationError:
        raise AgentProtocolError(
            "Agent returned an invalid database restore status."
        ) from None


class RestoreInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    database_id: str | None = Field(default=None, pattern=r"^[1-9][0-9]{0,18}$")
    password: SecretStr | None = Field(default=None, min_length=16, max_length=128)

    @model_validator(mode="after")
    def validate_restore(self) -> Self:
        if self.database_id is not None and int(self.database_id) >= 2**63:
            raise ValueError("Invalid database ID.")
        if (self.database_id is None) != (self.password is None):
            raise ValueError(
                "A database restore requires the current database password."
            )
        if self.password is not None:
            password = self.password.get_secret_value()
            if any(not " " <= char <= "~" or char in "'\"\\" for char in password):
                raise ValueError("Invalid database password format.")
        return self


class AgentArchive(BaseModel):
    size_bytes: int = Field(strict=True, gt=0, le=10 * 1024**3)
    storage_bytes: int | None = Field(default=None, strict=True, gt=0)
    storage_limit: int | None = Field(default=None, strict=True, gt=0)
    databases: list[SavedDatabase]


def now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None else None


def schedule_view(
    account: Account, schedule: AccountBackupSchedule | None
) -> ScheduleView:
    return ScheduleView.model_validate(
        {
            "account_id": str(account.id),
            "username": account.username,
            "frequency": schedule.frequency if schedule else "disabled",
            "keep": schedule.keep if schedule else DEFAULT_KEEP,
            "next_run_at": utc(schedule.next_run_at) if schedule else None,
        }
    )


def set_schedule(
    db: Session, account_id: int, config: ScheduleInput, user_id: int, ip: str
) -> ScheduleView:
    with write_transaction(db):
        account = accounts.get(db, account_id)
        accounts.require_available(account)
        schedule = db.get(AccountBackupSchedule, account_id)
        if schedule is None:
            schedule = AccountBackupSchedule(account_id=account_id)
            db.add(schedule)
        if schedule.frequency != config.frequency:
            period = PERIODS.get(config.frequency)
            schedule.next_run_at = now() + period if period else None
        schedule.frequency = config.frequency
        schedule.keep = config.keep
        audit(
            db,
            "backup.schedule",
            f"account:{account_id}",
            user_id=user_id,
            ip=ip,
            details={"frequency": config.frequency, "keep": config.keep},
        )
        return schedule_view(account, schedule)


def inventory(db: Session, owner: int) -> list[BackupAccountView]:
    rows = db.scalars(
        select(Account).where(Account.owner_user_id == owner).order_by(Account.id)
    )
    own = {
        account.id: BackupAccountView(
            id=str(account.id),
            username=account.username,
            available=not account.deletion_pending,
            active=account.status == "active",
            backups=[],
        )
        for account in rows
    }
    backups = db.execute(
        select(AccountBackup, Job)
        .join(Job, Job.id == AccountBackup.job_id)
        .join(Account, Account.id == AccountBackup.account_id)
        .where(Account.owner_user_id == owner, AccountBackup.removing.is_(False))
        .order_by(Job.id.desc())
    )
    for archive, job in backups:
        own[archive.account_id].backups.append(
            ArchiveView.model_validate(
                {
                    "id": archive.id,
                    "job_id": str(job.id),
                    "created_at": job.created_at.replace(tzinfo=UTC),
                    "status": job.status,
                    "size_bytes": archive.size_bytes,
                    "databases": archive.databases,
                    "remote_status": archive.remote_status,
                }
            )
        )
    return list(own.values())


def _active_backup_work() -> ColumnElement[bool]:
    # Keep a push's verified backup available until publication settles.
    params = case((func.json_valid(Job.params) == 1, Job.params), else_=literal("{}"))
    return Job.status.in_(PENDING) & (
        (Job.kind == KIND)
        | (
            (Job.kind == "appinstall.run")
            & func.json_extract(params, "$.wordpress_backup_job_id").is_not(None)
        )
    )


def busy(db: Session, account_id: int) -> bool:
    return (
        db.scalar(
            select(Job.id)
            .where(Job.account_id == account_id, _active_backup_work())
            .limit(1)
        )
        is not None
    )


def require_idle(db: Session, account_id: int) -> None:
    if busy(db, account_id):
        raise BackupConflict(
            "A backup, restore or WordPress push is already queued for this account."
        )


def queue_backup(
    db: Session, account: Account, user_id: int | None, ip: str | None
) -> Job:
    accounts.require_available(account)
    require_idle(db, account.id)
    keep = db.scalar(
        select(AccountBackupSchedule.keep).where(
            AccountBackupSchedule.account_id == account.id
        )
    )
    archives = db.execute(
        select(AccountBackup, Job)
        .join(Job, Job.id == AccountBackup.job_id)
        .where(
            AccountBackup.account_id == account.id,
            AccountBackup.size_bytes.is_not(None),
        )
        .order_by(Job.id.desc())
    ).all()
    budget = retention_budget(account, db.get(Plan, account.plan_id))
    if len(archives) > 1 and (
        any(archive.removing for archive, _ in archives)
        or len(archives) > (keep if keep is not None else DEFAULT_KEEP)
        or sum(archive_storage(archive, job) for archive, job in archives)
        > archive_budget(archives[0][1], budget)
    ):
        raise BackupConflict(
            "Backup retention is removing older archives. Try again shortly."
        )
    archive_id = uuid4().hex
    job = enqueue(
        db,
        KIND,
        {"action": "create", "archive": archive_id},
        account_id=account.id,
        user_id=user_id,
        ip=ip,
        audit_details={"action": "backup.create", "archive": archive_id},
    )
    db.add(
        AccountBackup(
            id=archive_id,
            account_id=account.id,
            job_id=job.id,
            databases=[],
            remote_status="disabled",
        )
    )
    return job


def ready_archive(db: Session, account_id: int, archive_id: str) -> AccountBackup:
    archive = db.get(AccountBackup, archive_id)
    if (
        archive is None
        or archive.account_id != account_id
        or archive.removing
        or archive.size_bytes is None
    ):
        raise ArchiveNotFound("Backup archive not found.")
    return archive


def restore_database(db: Session, archive: AccountBackup, database_id: str) -> Database:
    db_row = db.get(Database, int(database_id))
    if (
        db_row is None
        or db_row.account_id != archive.account_id
        or db_row.pending_operation is not None
    ):
        raise ArchiveNotFound("The database in this backup is no longer available.")
    for item in archive.databases:
        if (
            str(item["id"]) == database_id
            and item["name"] == db_row.name
            and item.get("engine", "mariadb") == db_row.engine
        ):
            reason = item.get("restore_unsupported_reason")
            if isinstance(reason, str) and reason:
                raise BackupConflict(
                    f"Restore not supported for this database because {reason}."
                )
            return db_row
    raise ArchiveNotFound("The database in this backup is no longer available.")


def credential(
    secret: str, archive_id: str, account_id: int, database_id: str
) -> Fernet:
    purpose = f"lpanel-backup-restore:{archive_id}:{account_id}:{database_id}".encode()
    return backup_targets.cipher(secret, purpose)


def queue_restore(
    db: Session,
    account: Account,
    archive_id: str,
    data: RestoreInput,
    secret: str,
    user_id: int,
    ip: str,
) -> Job:
    accounts.require_available(account)
    if account.status != "active":
        raise BackupConflict("The hosting account is suspended.")
    archive = ready_archive(db, account.id, archive_id)
    require_idle(db, account.id)
    params: dict[str, object] = {"action": "restore", "archive": archive_id}
    if data.database_id is not None and data.password is not None:
        restore_database(db, archive, data.database_id)
        params["database_id"] = data.database_id
        params["credential"] = (
            credential(secret, archive_id, account.id, data.database_id)
            .encrypt(data.password.get_secret_value().encode())
            .decode()
        )
    return enqueue(
        db,
        KIND,
        params,
        account_id=account.id,
        user_id=user_id,
        ip=ip,
        audit_details={
            "action": "backup.restore",
            "archive": archive_id,
            "database_id": data.database_id,
        },
    )


def filename(account_id: int, archive: str) -> str:
    if not 0 < account_id < 2**63 or not re.fullmatch(r"[a-f0-9]{32}", archive):
        raise ArchiveNotFound("Invalid backup archive identity.")
    return f"{account_id}-{archive}.tar.gz"


def open_archive(account_id: int, archive_id: str, size: int) -> BinaryIO:
    path = STORAGE_DIR / filename(account_id, archive_id)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise ArchiveNotFound("Backup archive not found.") from None
    source = os.fdopen(fd, "rb")
    try:
        fcntl.flock(source, fcntl.LOCK_SH | fcntl.LOCK_NB)
        stat = os.fstat(source.fileno())
        if (
            not S_ISREG(stat.st_mode)
            or stat.st_nlink != 1
            or stat.st_size != size
            or stat.st_mode & 0o137
        ):
            raise ArchiveNotFound("Backup archive is unavailable.")
    except OSError:
        source.close()
        raise ArchiveNotFound("Backup archive is unavailable.") from None
    except BaseException:
        source.close()
        raise
    return source


class DownloadLimit(Exception):
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


class DownloadLimiter:
    def __init__(self) -> None:
        self._lock = Lock()
        self._users: set[int] = set()

    @contextmanager
    def slot(self, user_id: int) -> Iterator[None]:
        with self._lock:
            if user_id in self._users:
                raise DownloadLimit(429)
            if len(self._users) >= 8:
                raise DownloadLimit(503)
            self._users.add(user_id)
        try:
            yield
        finally:
            with self._lock:
                self._users.remove(user_id)


def stream(source: BinaryIO) -> Iterator[bytes]:
    while data := source.read(256 * 1024):
        yield data


def remote_config(db: Session, secret: str) -> backup_targets.TargetConfig | None:
    stored = db.get(Setting, backup_targets.TARGET_SETTING)
    if stored is None:
        return None
    if not isinstance(stored.value, str):
        raise BackupConflict("The remote backup configuration could not be read.")
    try:
        return backup_targets.decrypt(stored.value, secret)
    except (InvalidToken, ValidationError):
        raise BackupConflict(
            "The remote backup configuration could not be read."
        ) from None


def set_remote(
    db: Session,
    config: backup_targets.TargetConfig | None,
    secret: str,
    user_id: int,
    ip: str,
) -> None:
    with write_transaction(db):
        stored = db.get(Setting, backup_targets.TARGET_SETTING)
        if config is not None:
            token = backup_targets.encrypt(config, secret)
            if stored is None:
                db.add(Setting(key=backup_targets.TARGET_SETTING, value=token))
            else:
                stored.value = token
        elif stored is not None:
            db.delete(stored)
        audit(
            db,
            "backup.remote",
            "backups",
            user_id=user_id,
            ip=ip,
            details={"kind": config.kind if config is not None else None},
        )


def retention_budget(account: Account, plan: Plan | None) -> int:
    if plan is None or not accounts.valid_disk_quota(plan.disk_mb):
        return 0
    return min(plan.disk_mb, account.provisioned_disk_mb or plan.disk_mb) * 1024**2


def archive_budget(job: Job, budget: int) -> int:
    limit = job.params.get("storage_limit")
    return min(limit, budget) if type(limit) is int and limit > 0 else budget


def archive_storage(archive: AccountBackup, job: Job) -> int:
    usage = job.params.get("storage_bytes")
    size = archive.size_bytes or 0
    if type(usage) is int and usage >= size:
        return usage
    try:
        stat = (STORAGE_DIR / filename(archive.account_id, archive.id)).lstat()
        if S_ISREG(stat.st_mode):
            return max(size, stat.st_blocks * 512)
    except (ArchiveNotFound, OSError):
        pass
    return size


def _database_params(database: Database) -> dict[str, JsonValue]:
    params: dict[str, JsonValue] = {
        "id": database.id,
        "name": database.name,
        "db_user": database.db_user,
    }
    if database.engine == "postgresql":
        params["engine"] = database.engine
    return params


def _create_params(db: Session, account: Account) -> dict[str, JsonValue]:
    plan = db.get(Plan, account.plan_id)
    if plan is None or not accounts.valid_disk_quota(plan.disk_mb):
        raise BackupConflict("The hosting plan has no valid backup storage allowance.")
    disk_mb = min(plan.disk_mb, account.provisioned_disk_mb or plan.disk_mb)
    sites = db.scalars(
        select(Site).where(Site.account_id == account.id).order_by(Site.id)
    ).all()
    databases = db.scalars(
        select(Database).where(Database.account_id == account.id).order_by(Database.id)
    ).all()
    if any(site.pending_operation is not None for site in sites) or any(
        item.pending_operation is not None for item in databases
    ):
        raise BackupConflict(
            "Finish pending site and database changes before creating a backup."
        )
    return {
        "plan_id": account.plan_id,
        "disk_mb": disk_mb,
        "sites": [
            {
                "domain": item.domain,
                "aliases": list[JsonValue](item.aliases),
                "php_version": item.php_version,
                "ssl_enabled": item.ssl_enabled,
            }
            for item in sites
        ],
        "databases": [_database_params(item) for item in databases],
    }


async def _upload(
    config: backup_targets.TargetConfig, account_id: int, archive_id: str, size: int
) -> None:
    with open_archive(account_id, archive_id, size) as source:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "lpanel.services.backup_targets",
            str(source.fileno()),
            filename(account_id, archive_id),
            str(size),
            pass_fds=(source.fileno(),),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(
                process.communicate(backup_targets.serialize(config)), REMOTE_TIMEOUT
            )
        finally:
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
        if process.returncode != 0:
            raise OSError("Remote backup upload failed.")


def _delete_credential(db: Session, job_id: int) -> None:
    current = db.get(Job, job_id)
    if current is not None and "credential" in current.params:
        current.params = {
            key: value for key, value in current.params.items() if key != "credential"
        }


async def run_job(
    engine: Engine,
    agent: AgentClient,
    path: Path,
    secret: str,
    licensing: LicenseService,
    job: Job,
) -> JobOutcome:
    action = job.params.get("action")
    archive_id = job.params.get("archive")
    account_id = job.account_id
    if action == "restore":
        # A restore credential is usable only by the already claimed job.
        with Session(engine) as db, write_transaction(db):
            _delete_credential(db, job.id)
    if (
        action not in ("create", "restore")
        or not isinstance(archive_id, str)
        or account_id is None
    ):
        return JobOutcome(error="Backup job target is unavailable.")
    try:
        with (
            Session(engine, expire_on_commit=False) as db,
            accounts.lock_existing(db, path, account_id),
        ):
            with db.begin():
                account = accounts.get(db, account_id)
                accounts.require_available(account)
                archive = db.get(AccountBackup, archive_id)
                if (
                    archive is None
                    or archive.account_id != account_id
                    or archive.removing
                ):
                    raise ArchiveNotFound("Backup archive not found.")
                params: dict[str, JsonValue] = {
                    "user": account.username,
                    "account_id": account_id,
                    "archive": archive_id,
                }
                if action == "restore":
                    if account.status != "active":
                        raise BackupConflict("The hosting account is suspended.")
                    ready_archive(db, account_id, archive_id)
                    database_id = job.params.get("database_id")
                    if isinstance(database_id, str):
                        item = restore_database(db, archive, database_id)
                        token = job.params.get("credential")
                        if not isinstance(token, str):
                            raise BackupConflict(
                                "The database restore credential is unavailable."
                            )
                        params["password"] = (
                            credential(secret, archive_id, account_id, database_id)
                            .decrypt(token.encode(), ttl=24 * 60 * 60)
                            .decode()
                        )
                        params["database"] = _database_params(item)
                elif archive.size_bytes is None:
                    licensing.require_active()
                    params.update(_create_params(db, account))
            if action == "restore" or archive.size_bytes is None:
                identity = await agent.call(
                    "backup.identity", {"user": account.username}
                )
                uid = identity.get("uid") if isinstance(identity, dict) else None
                if type(uid) is not int or uid < 1000:
                    raise BackupConflict(
                        "Could not verify the hosting account identity."
                    )
                params["account_uid"] = uid
                result = await agent.call(
                    f"backup.{action}", params, response_timeout=BACKUP_RPC_TIMEOUT
                )
                if action == "restore":
                    return JobOutcome(result={"archive": archive_id})
                confirmed = AgentArchive.model_validate(result)
                with write_transaction(db):
                    updated = db.get(AccountBackup, archive_id, populate_existing=True)
                    if updated is None:
                        raise ArchiveNotFound("Backup archive not found.")
                    updated.size_bytes = confirmed.size_bytes
                    current = db.get(Job, job.id)
                    if current is None:
                        raise ArchiveNotFound("Backup job not found.")
                    current.params = {
                        **current.params,
                        "storage_bytes": confirmed.storage_bytes,
                        "storage_limit": confirmed.storage_limit,
                    }
                    updated.databases = [
                        item.model_dump() for item in confirmed.databases
                    ]
                    updated.remote_status = (
                        "disabled"
                        if db.get(Setting, backup_targets.TARGET_SETTING) is None
                        else "pending"
                    )
                    archive = updated
            if archive.size_bytes is None:
                raise ArchiveNotFound("Backup archive not found.")
            remote_status = archive.remote_status
    except (
        ArchiveNotFound,
        BackupConflict,
        accounts.AccountConflict,
        accounts.AccountNotFound,
        AgentError,
        LicenseRestricted,
    ) as error:
        return JobOutcome(error=str(error))
    except (InvalidToken, UnicodeError):
        return JobOutcome(error="The database restore credential could not be read.")
    except ValidationError:
        return JobOutcome(error="The agent did not confirm the backup archive.")

    return JobOutcome(result={"archive": archive_id, "remote_status": remote_status})


def _next_upload(engine: Engine) -> tuple[int, str, int] | None:
    with Session(engine) as db:
        row = db.scalars(
            select(AccountBackup)
            .join(Job, Job.id == AccountBackup.job_id)
            .join(Account, Account.id == AccountBackup.account_id)
            .where(
                Job.status == "ok",
                Account.deletion_pending.is_(False),
                AccountBackup.remote_status == "pending",
                AccountBackup.removing.is_(False),
                AccountBackup.size_bytes.is_not(None),
            )
            .order_by(AccountBackup.job_id)
            .limit(1)
        ).first()
        if row is not None and row.size_bytes is not None:
            return row.account_id, row.id, row.size_bytes
    return None


def _read_remote_config(
    engine: Engine, secret: str
) -> backup_targets.TargetConfig | None:
    with Session(engine) as db:
        return remote_config(db, secret)


def _finish_upload(engine: Engine, archive_id: str, status: RemoteStatus) -> None:
    with Session(engine) as db, write_transaction(db):
        row = db.get(AccountBackup, archive_id)
        if row is not None and row.remote_status == "pending":
            row.remote_status = status
            job = db.get(Job, row.job_id)
            if job is not None and isinstance(job.result, dict):
                job.result = {**job.result, "remote_status": status}


async def run_remote(engine: Engine, secret: str) -> None:
    while True:
        try:
            item = await run_db_operation(_next_upload, engine)
            if item is not None:
                status: RemoteStatus = "failed"
                try:
                    config = await run_db_operation(_read_remote_config, engine, secret)
                    if config is not None:
                        await _upload(config, *item)
                    status = "disabled" if config is None else "uploaded"
                except (
                    ArchiveNotFound,
                    BackupConflict,
                    OSError,
                    TimeoutError,
                ) as error:
                    logger.warning(
                        "Remote backup upload failed (%s)", type(error).__name__
                    )
                await run_db_operation(_finish_upload, engine, item[1], status)
                continue
        except SQLAlchemyError as error:
            logger.warning(
                "Remote backup queue could not access SQLite (%s)", type(error).__name__
            )
        await asyncio.sleep(REMOTE_POLL_INTERVAL)


async def recover(
    engine: Engine,
    agent: AgentClient,
    path: Path,
    secret: str,
    licensing: LicenseService,
    job: Job,
) -> JobOutcome:
    if job.params.get("action") == "restore":

        def discard(db: Session) -> bool:
            _delete_credential(db, job.id)
            return True

        return JobOutcome(
            error="Restore interrupted. Check the destination before retrying.",
            persist=discard,
        )
    # Archive publication is atomic and keyed by the original job's UUID.
    return await run_job(engine, agent, path, secret, licensing, job)


def _maintenance(
    engine: Engine,
    current: datetime,
    schedule_enabled: bool,
    after: tuple[int, str] | None = None,
) -> list[tuple[int, str]]:
    due_schedules = (
        select(AccountBackupSchedule, Account)
        .join(Account, Account.id == AccountBackupSchedule.account_id)
        .where(
            AccountBackupSchedule.next_run_at <= current,
            Account.deletion_pending.is_(False),
        )
    )
    # An idle poll should not compete with provisioning for the writer lock.
    with Session(engine) as db:
        has_archives = db.scalar(select(AccountBackup.id).limit(1)) is not None
        if not has_archives and (
            not schedule_enabled or db.scalar(due_schedules.limit(1)) is None
        ):
            return []

    with Session(engine) as db, write_transaction(db):
        kept: dict[int, int] = {}
        budgets: dict[int, int] = {}
        used: dict[int, int] = {}
        pruning: list[AccountBackup] = []
        archives = db.execute(
            select(AccountBackup, Job, Account, Plan, AccountBackupSchedule.keep)
            .join(Job, Job.id == AccountBackup.job_id)
            .outerjoin(Account, Account.id == AccountBackup.account_id)
            .outerjoin(Plan, Plan.id == Account.plan_id)
            .outerjoin(
                AccountBackupSchedule, AccountBackupSchedule.account_id == Account.id
            )
            .where(Job.status.not_in(PENDING))
            .order_by(AccountBackup.account_id, Job.id.desc())
        )
        active = set(db.scalars(select(Job.account_id).where(_active_backup_work())))
        for backup, job, account, plan, keep in archives:
            account_id = backup.account_id
            if account is not None and account_id in active:
                continue
            remove = backup.removing or account is None
            if not remove and account is not None:
                if backup.size_bytes is None:
                    remove = job.created_at < current - timedelta(days=1)
                else:
                    count = kept.get(account_id, 0) + 1
                    kept[account_id] = count
                    if count == 1:
                        budgets[account_id] = archive_budget(
                            job, retention_budget(account, plan)
                        )
                    used[account_id] = used.get(account_id, 0) + archive_storage(
                        backup, job
                    )
                    remove = count > 1 and (
                        count > (keep if keep is not None else DEFAULT_KEEP)
                        or used[account_id] > budgets[account_id]
                    )
            if remove:
                pruning.append(backup)

        if schedule_enabled:
            schedules = db.execute(
                due_schedules.order_by(AccountBackupSchedule.next_run_at, Account.id)
            )
            pruning_accounts = {row.account_id for row in pruning}
            for schedule, account in schedules:
                if account.id not in pruning_accounts and account.id not in active:
                    period = PERIODS.get(schedule.frequency)
                    if period is not None:
                        try:
                            queue_backup(db, account, None, None)
                        except BackupConflict:
                            continue
                        schedule.next_run_at = current + period

        start = next(
            (
                index + 1
                for index, row in enumerate(pruning)
                if (row.account_id, row.id) == after
            ),
            0,
        )
        batch = (pruning[start:] + pruning[:start])[:20]
        for row in batch:
            row.removing = True
        return [(row.account_id, row.id) for row in batch]


def _finish_prune(engine: Engine, archive_id: str) -> None:
    with Session(engine) as db, write_transaction(db):
        backup = db.get(AccountBackup, archive_id)
        if backup is not None and backup.removing:
            db.delete(backup)
            audit(
                db,
                "backup.prune",
                f"account:{backup.account_id}",
                details={"archive": archive_id},
            )


async def run_schedule(
    engine: Engine, agent: AgentClient, licensing: LicenseService, stop: asyncio.Event
) -> None:
    after = None
    while not stop.is_set():
        try:
            try:
                licensing.require_active()
                enabled = True
            except LicenseRestricted:
                enabled = False
            pruning = await run_db_operation(
                _maintenance, engine, now(), enabled, after
            )
            for account_id, archive_id in pruning:
                if stop.is_set():
                    return
                after = account_id, archive_id
                try:
                    await agent.call(
                        "backup.delete",
                        {"account_id": account_id, "archive": archive_id},
                        response_timeout=5,
                    )
                except AgentError as error:
                    logger.warning(
                        "Backup retention could not remove an archive (%s)", error.code
                    )
                    continue
                await run_db_operation(_finish_prune, engine, archive_id)
        except SQLAlchemyError as error:
            logger.warning(
                "Backup schedule could not access SQLite (%s)", type(error).__name__
            )
        try:
            await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL)
        except TimeoutError:
            continue
