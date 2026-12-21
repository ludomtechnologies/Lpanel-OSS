from __future__ import annotations

import asyncio
import fcntl
import logging
import os
import re
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import groupby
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
from sqlalchemy import (
    ColumnElement,
    Engine,
    Select,
    case,
    func,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased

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
    RemoteBackupCopy,
    Setting,
    Site,
)
from lpanel.services import accounts, backup_targets, notifications
from lpanel.services.audit import audit
from lpanel.services.jobs import JobOutcome, enqueue, run_db_operation

KIND = "account.backup"
STORAGE_DIR = Path("/var/lib/lpanel-backups")
DEFAULT_KEEP = 3
MAX_POINTS_PER_FULL = 7
MAX_FULL_AGE = timedelta(days=28)
POLL_INTERVAL = 30.0
REMOTE_POLL_INTERVAL = 2.0
REMOTE_UPLOAD_SLOTS = 2
REMOTE_TIMEOUT = 15 * 60.0
REMOTE_CONTROL_TIMEOUT = 60.0
FTP_TRANSFER_BYTES_PER_SECOND = 4 * 1024**2
MAX_ARCHIVE_BYTES = 10 * 1024**3
REMOTE_UPLOAD_RETRIES = (15, 60)
# Give an archive that has already been attempted time for retries.
REMOTE_ATTEMPT_WINDOW = timedelta(
    seconds=2 * (REMOTE_TIMEOUT + REMOTE_CONTROL_TIMEOUT) + REMOTE_POLL_INTERVAL
)
REMOTE_PRUNE_RETRY = timedelta(minutes=5)
DRIVE_AUTHORIZATION_SETTING = "backup.remote.drive_authorization_failed"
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


class RemoteTargetChanged(Exception):
    pass


@dataclass(frozen=True)
class RemoteConfiguration:
    config: backup_targets.TargetConfig
    token: str = field(repr=False)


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
    base_archive: BackupId | None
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
    size_bytes: int = Field(strict=True, gt=0, le=MAX_ARCHIVE_BYTES)
    storage_bytes: int | None = Field(default=None, strict=True, gt=0)
    storage_limit: int | None = Field(default=None, strict=True, gt=0)
    base_archive: BackupId | None = None
    databases: list[SavedDatabase]
    site_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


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
                    "base_archive": archive.base_archive,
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
            Job.kind.in_(("appinstall.run", "site.copy"))
            & func.coalesce(
                func.json_extract(params, "$.backup_job_id"),
                func.json_extract(params, "$.wordpress_backup_job_id"),
            ).is_not(None)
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
            "A backup, restore or staging push is already queued for this account."
        )


def queue_backup(
    db: Session,
    account: Account,
    user_id: int | None,
    ip: str | None,
    *,
    snapshot_site: str | None = None,
    site_copy_managed: bool = False,
) -> Job:
    accounts.require_available(account)
    require_idle(db, account.id)
    configured_keep = db.scalar(
        select(AccountBackupSchedule.keep).where(
            AccountBackupSchedule.account_id == account.id
        )
    )
    keep = configured_keep if configured_keep is not None else DEFAULT_KEEP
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
    base_archive = None
    if archives:
        newest, job = archives[0]
        protected = {newest.id, newest.base_archive}
        effective_budget = archive_budget(job, budget)
        offsite = {
            archive_id
            for row, job in archives
            if _pending_offsite(row, job)
            for archive_id in (row.id, row.base_archive)
        }
        sizes = {row.id: archive_storage(row, job) for row, job in archives}
        local = sizes.keys() - offsite
        used = sum(sizes.values())
        over_budget = used > effective_budget
        # Pending copies can exceed the ordinary retention count. The agent
        # still enforces its filesystem limit, and maintenance enforces the
        # account's configured byte cap.
        if (
            any(row.removing for row, _ in archives)
            or (used > budget and bool(sizes.keys() - protected))
            or (
                (
                    len(local) > keep
                    or sum(sizes[item] for item in local) > effective_budget
                )
                and bool(local - protected)
            )
        ):
            raise BackupConflict(
                "Backup retention is removing older archives. Try again shortly."
            )
        # Failed create jobs survive archive pruning. Keep trying a full backup
        # until a verified replacement gives the account a new starting point.
        failed_since_newest = db.scalar(
            select(Job.id)
            .where(
                Job.account_id == account.id,
                Job.kind == KIND,
                Job.id > newest.job_id,
                Job.status == "failed",
                Job.params["action"].as_string() == "create",
            )
            .limit(1)
        )
        if not site_copy_managed and not over_budget and failed_since_newest is None:
            for count, (row, job) in enumerate(archives, start=1):
                if count >= min(keep, MAX_POINTS_PER_FULL):
                    break
                if row.base_archive is None:
                    if job.params.get("site_copy_managed") is True:
                        break
                    if job.status == "ok" and job.created_at >= now() - MAX_FULL_AGE:
                        base_archive = row.id
                    break
    archive_id = uuid4().hex
    job = enqueue(
        db,
        KIND,
        {
            "action": "create",
            "archive": archive_id,
            **({"site_copy_managed": True} if site_copy_managed else {}),
            **({"snapshot_site": snapshot_site} if snapshot_site is not None else {}),
        },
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
            base_archive=base_archive,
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


def remote_config(db: Session, secret: str) -> RemoteConfiguration | None:
    stored = db.get(Setting, backup_targets.TARGET_SETTING)
    if stored is None:
        return None
    if not isinstance(stored.value, str):
        raise BackupConflict("The remote backup configuration could not be read.")
    try:
        return RemoteConfiguration(
            backup_targets.decrypt(stored.value, secret), stored.value
        )
    except (InvalidToken, ValidationError):
        raise BackupConflict(
            "The remote backup configuration could not be read."
        ) from None


def remote_target_view(
    db: Session, secret: str
) -> backup_targets.TargetLocation | None:
    target = remote_config(db, secret)
    if target is None:
        return None
    return backup_targets.location(
        target.config,
        authorization_failed=db.get(Setting, DRIVE_AUTHORIZATION_SETTING) is not None,
    )


def _require_remote_target(db: Session, target: RemoteConfiguration | None) -> None:
    stored = db.get(Setting, backup_targets.TARGET_SETTING)
    if (stored is None and target is None) or (
        stored is not None and target is not None and stored.value == target.token
    ):
        return
    raise RemoteTargetChanged


def _set_drive_authorization_failed(db: Session, failed: bool) -> None:
    stored = db.get(Setting, DRIVE_AUTHORIZATION_SETTING)
    if failed and stored is None:
        db.add(Setting(key=DRIVE_AUTHORIZATION_SETTING, value=True))
    elif not failed and stored is not None:
        db.delete(stored)


def set_remote(
    db: Session,
    config: backup_targets.TargetConfig | None,
    secret: str,
    user_id: int,
    ip: str,
) -> None:
    with write_transaction(db):
        stored = db.get(Setting, backup_targets.TARGET_SETTING)
        if isinstance(config, backup_targets.DriveConfig) and stored is not None:
            try:
                previous = remote_config(db, secret)
            except BackupConflict:
                if "client_secret" not in config.model_fields_set:
                    raise
                previous = None
            if previous is not None and isinstance(
                previous.config, backup_targets.DriveConfig
            ):
                existing = previous.config
                if (
                    existing.client_id == config.client_id
                    and "client_secret" not in config.model_fields_set
                ):
                    config = config.model_copy(
                        update={"client_secret": existing.client_secret}
                    )
                if (
                    existing.client_id == config.client_id
                    and existing.folder_id == config.folder_id
                    and existing != config
                ):
                    _retry_drive_uploads(db)
        if config is not None:
            token = backup_targets.encrypt(config, secret)
            if stored is None:
                db.add(Setting(key=backup_targets.TARGET_SETTING, value=token))
            else:
                stored.value = token
        elif stored is not None:
            db.delete(stored)
        _set_drive_authorization_failed(db, False)
        audit(
            db,
            "backup.remote",
            "backups",
            user_id=user_id,
            ip=ip,
            details={"kind": config.kind if config is not None else None},
        )


def _retry_drive_uploads(db: Session) -> None:
    current = now()
    rows = db.execute(
        select(AccountBackup, Job)
        .join(Job, Job.id == AccountBackup.job_id)
        .join(Account, Account.id == AccountBackup.account_id)
        .where(
            Job.status == "ok",
            Account.deletion_pending.is_(False),
            AccountBackup.removing.is_(False),
            AccountBackup.size_bytes.is_not(None),
            AccountBackup.remote_status.in_(("pending", "failed")),
        )
    )
    for archive, job in rows:
        archive.remote_status = "pending"
        archive.remote_retry_at = current
        archive.remote_attempts = 0
        if isinstance(job.result, dict):
            job.result = {**job.result, "remote_status": "pending"}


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
                "pointers": list[JsonValue](item.pointers),
                "php_version": item.php_version,
                "ssl_enabled": item.ssl_enabled,
            }
            for item in sites
        ],
        "databases": [_database_params(item) for item in databases],
    }


def site_copy_request(
    db: Session, account: Account, job_id: int
) -> dict[str, JsonValue]:
    job = db.get(Job, job_id)
    archive_id = job.params.get("archive") if job is not None else None
    archive = db.get(AccountBackup, archive_id) if isinstance(archive_id, str) else None
    if (
        job is None
        or job.kind != KIND
        or job.status != "queued"
        or job.params.get("site_copy_managed") is not True
        or archive is None
        or archive.account_id != account.id
        or archive.removing
    ):
        raise BackupConflict("The automatic backup is unavailable.")
    snapshot = job.params.get("snapshot_site")
    if not isinstance(snapshot, str):
        raise BackupConflict("The automatic backup has no live site.")
    return {
        **_create_params(db, account),
        "archive": archive.id,
        "account_id": account.id,
        "user": account.username,
        "snapshot_site": snapshot,
    }


def finish_site_copy_backup(
    db: Session,
    job_id: int,
    confirmed: AgentArchive | None,
) -> None:
    job = db.get(Job, job_id)
    if (
        job is None
        or job.status != "queued"
        or job.params.get("site_copy_managed") is not True
    ):
        return
    archive = db.get(AccountBackup, job.params.get("archive"))
    job.finished_at = now().replace(tzinfo=None)
    if archive is None or confirmed is None or confirmed.base_archive is not None:
        job.status = "failed"
        job.error = "The automatic backup was not confirmed."
    else:
        archive.size_bytes = confirmed.size_bytes
        archive.databases = [item.model_dump() for item in confirmed.databases]
        archive.remote_status = (
            "disabled"
            if db.get(Setting, backup_targets.TARGET_SETTING) is None
            else "pending"
        )
        job.status = "ok"
        job.result = {"archive": archive.id, "remote_status": archive.remote_status}
        job.params = {
            **job.params,
            "storage_bytes": confirmed.storage_bytes,
            "storage_limit": confirmed.storage_limit,
            "site_fingerprint": confirmed.site_fingerprint,
        }
    audit(db, f"job.{job.status}", f"job:{job.id}")


async def _upload(
    engine: Engine,
    target: RemoteConfiguration,
    account_id: int,
    archive_id: str,
    size: int,
    *,
    verify_existing: bool = False,
    file_id: str | None = None,
) -> None:
    with open_archive(account_id, archive_id, size) as source:
        await _remote_process(
            engine,
            target,
            "verify-existing" if verify_existing else "upload",
            filename(account_id, archive_id),
            source=source,
            size=size,
            file_id=file_id,
        )


def _remote_transfer_timeout(config: backup_targets.TargetConfig, size: int) -> float:
    if isinstance(config, backup_targets.FtpConfig):
        # FTP verification reads the whole archive back before publishing it.
        return REMOTE_TIMEOUT + 2 * size / FTP_TRANSFER_BYTES_PER_SECOND
    return REMOTE_TIMEOUT


async def _remote_process(
    engine: Engine,
    target: RemoteConfiguration,
    operation: str,
    name: str = "",
    *,
    source: BinaryIO | None = None,
    size: int = 0,
    file_id: str | None = None,
) -> bytes:
    descriptor = source.fileno() if source is not None else -1
    credentials = backup_targets.serialize(target.config)
    args = [str(descriptor), name, str(size), operation]
    if file_id is not None:
        args.append(file_id)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "lpanel.services.backup_targets",
        *args,
        pass_fds=(descriptor,) if source is not None else (),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE
        if operation == "allocate"
        else asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        # The child cannot contact the provider until it receives its config.
        # Serialize that handoff with target writes without waiting for SQLite
        # or holding its writer lock during the transfer.
        with Session(engine) as db, write_transaction(db, busy_timeout_ms=0):
            _require_remote_target(db, target)
            if process.stdin is None or process.stdin.is_closing():
                raise OSError("Remote backup worker input is unavailable.")
            process.stdin.write(credentials)
            process.stdin.close()
        output, _ = await asyncio.wait_for(
            process.communicate(),
            _remote_transfer_timeout(target.config, size)
            if source is not None
            else REMOTE_CONTROL_TIMEOUT,
        )
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
    if (
        isinstance(target.config, backup_targets.DriveConfig)
        and process.returncode == backup_targets.DRIVE_AUTHORIZATION_EXIT
    ):
        raise backup_targets.DriveAuthorizationError
    if process.returncode != 0:
        raise OSError("Remote backup operation failed.")
    return output or b""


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
                    if archive.base_archive is not None:
                        params["base_archive"] = archive.base_archive
                    snapshot_site = job.params.get("snapshot_site")
                    if isinstance(snapshot_site, str):
                        params["snapshot_site"] = snapshot_site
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
                if confirmed.base_archive not in (None, archive.base_archive):
                    raise BackupConflict(
                        "The agent confirmed an unexpected backup base."
                    )
                with write_transaction(db):
                    updated = db.get(AccountBackup, archive_id, populate_existing=True)
                    if updated is None:
                        raise ArchiveNotFound("Backup archive not found.")
                    updated.size_bytes = confirmed.size_bytes
                    updated.base_archive = confirmed.base_archive
                    current = db.get(Job, job.id)
                    if current is None:
                        raise ArchiveNotFound("Backup job not found.")
                    current.params = {
                        **current.params,
                        "storage_bytes": confirmed.storage_bytes,
                        "storage_limit": confirmed.storage_limit,
                        **(
                            {"site_fingerprint": confirmed.site_fingerprint}
                            if confirmed.site_fingerprint is not None
                            else {}
                        ),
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


def _eligible_uploads(current: datetime) -> Select[tuple[AccountBackup]]:
    return (
        select(AccountBackup)
        .join(Job, Job.id == AccountBackup.job_id)
        .join(Account, Account.id == AccountBackup.account_id)
        .where(
            Job.status == "ok",
            Account.deletion_pending.is_(False),
            AccountBackup.remote_status == "pending",
            or_(
                AccountBackup.remote_retry_at.is_(None),
                AccountBackup.remote_retry_at <= current,
            ),
            or_(
                AccountBackup.remote_upload_until.is_(None),
                AccountBackup.remote_upload_until <= current,
            ),
            AccountBackup.removing.is_(False),
            AccountBackup.size_bytes.is_not(None),
        )
    )


def _next_upload(
    engine: Engine, after_account: int = 0, active_accounts: tuple[int, ...] = ()
) -> tuple[int, str, int] | None:
    with Session(engine) as db:
        row = db.scalars(
            _eligible_uploads(now())
            .where(AccountBackup.account_id.not_in(active_accounts))
            .order_by(
                AccountBackup.account_id <= after_account,
                AccountBackup.account_id,
                AccountBackup.job_id,
            )
            .limit(1)
        ).first()
        if row is not None and row.size_bytes is not None:
            return row.account_id, row.id, row.size_bytes
    return None


def _claim_upload(
    engine: Engine, target: RemoteConfiguration | None, archive_id: str, until: datetime
) -> bool:
    with Session(engine) as db, write_transaction(db):
        _require_remote_target(db, target)
        current = now()
        archive = db.scalar(
            _eligible_uploads(current).where(AccountBackup.id == archive_id)
        )
        if archive is None:
            return False
        archive.remote_upload_until = until
        return True


def _release_upload(engine: Engine, archive_id: str, until: datetime) -> None:
    with Session(engine) as db, write_transaction(db):
        db.execute(
            update(AccountBackup)
            .where(
                AccountBackup.id == archive_id,
                AccountBackup.remote_upload_until == until,
            )
            .values(remote_upload_until=None)
        )


def _recover_uploads(engine: Engine) -> None:
    # The worker holds the process lock, so every existing claim is abandoned.
    with Session(engine) as db, write_transaction(db):
        db.execute(
            update(AccountBackup)
            .where(AccountBackup.remote_upload_until.is_not(None))
            .values(remote_upload_until=None)
        )


def _read_remote_config(engine: Engine, secret: str) -> RemoteConfiguration | None:
    with Session(engine) as db:
        return remote_config(db, secret)


def _read_upload_base(
    engine: Engine, account_id: int, archive_id: str
) -> tuple[int, str, int] | None:
    with Session(engine) as db:
        archive = ready_archive(db, account_id, archive_id)
        if archive.base_archive is None:
            return None
        base = ready_archive(db, account_id, archive.base_archive)
        if base.size_bytes is None or base.base_archive is not None:
            raise ArchiveNotFound(
                "Full backup required for the remote copy is unavailable."
            )
        return account_id, base.id, base.size_bytes


def _notify_offsite_failure(db: Session, account: Account, archive_id: str) -> None:
    notifications.publish(
        db,
        notifications.EventKind.BACKUP_FAILED,
        f"account:{account.id}:remote",
        archive_id,
        f"Could not deliver the offsite backup for {account.username}.",
        account=account,
    )


def _finish_upload(
    engine: Engine,
    target: RemoteConfiguration | None,
    archive_id: str,
    status: RemoteStatus,
    *,
    retry: bool = False,
    authorization_failed: bool = False,
) -> None:
    with Session(engine) as db, write_transaction(db):
        _require_remote_target(db, target)
        if (
            target is not None
            and isinstance(target.config, backup_targets.DriveConfig)
            and (authorization_failed or status == "uploaded")
        ):
            _set_drive_authorization_failed(db, authorization_failed)
        row = db.get(AccountBackup, archive_id)
        if row is not None and row.remote_status == "pending":
            if status != "disabled":
                row.remote_attempted = True
            if (
                retry
                and status == "failed"
                and row.remote_attempts < len(REMOTE_UPLOAD_RETRIES)
            ):
                row.remote_retry_at = now() + timedelta(
                    seconds=REMOTE_UPLOAD_RETRIES[row.remote_attempts]
                )
                row.remote_attempts += 1
                return
            row.remote_retry_at = None
            row.remote_status = status
            if status == "failed":
                account = db.get(Account, row.account_id)
                if account is not None:
                    _notify_offsite_failure(db, account, archive_id)
            job = db.get(Job, row.job_id)
            if job is not None and isinstance(job.result, dict):
                job.result = {**job.result, "remote_status": status}


def _record_remote_copy(
    engine: Engine,
    target: RemoteConfiguration,
    destination: str,
    account_id: int,
    archive_id: str,
) -> str | None:
    with Session(engine) as db, write_transaction(db):
        _require_remote_target(db, target)
        archive = ready_archive(db, account_id, archive_id)
        copy = db.get(RemoteBackupCopy, (destination, archive_id))
        if copy is None:
            # This record survives local pruning, including interrupted writes.
            db.add(
                RemoteBackupCopy(
                    destination=destination,
                    archive_id=archive_id,
                    account_id=account_id,
                    job_id=archive.job_id,
                    base_archive=archive.base_archive,
                )
            )
            return None
        return copy.file_id


def _set_remote_file_id(
    engine: Engine, destination: str, archive_id: str, file_id: str
) -> str:
    with Session(engine) as db, write_transaction(db):
        copy = db.get_one(RemoteBackupCopy, (destination, archive_id))
        if copy.file_id is None:
            copy.file_id = file_id
        return copy.file_id


def _verify_remote_copy(engine: Engine, destination: str, archive_id: str) -> None:
    with Session(engine) as db, write_transaction(db):
        db.get_one(RemoteBackupCopy, (destination, archive_id)).verified = True


async def _upload_managed(
    engine: Engine,
    target: RemoteConfiguration,
    config: backup_targets.ManagedConfig,
    item: tuple[int, str, int],
) -> None:
    account_id, archive_id, _ = item
    destination = backup_targets.destination(config)
    file_id = await run_db_operation(
        _record_remote_copy, engine, target, destination, account_id, archive_id
    )
    if isinstance(config, backup_targets.DriveConfig) and file_id is None:
        raw = (await _remote_process(engine, target, "allocate")).strip()
        if not re.fullmatch(backup_targets.DRIVE_ID.encode(), raw):
            raise OSError("Remote backup worker returned an invalid Drive file ID.")
        file_id = await run_db_operation(
            _set_remote_file_id, engine, destination, archive_id, raw.decode("ascii")
        )
    await _upload(engine, target, *item, verify_existing=True, file_id=file_id)
    await run_db_operation(_verify_remote_copy, engine, destination, archive_id)


def _next_remote_prune(
    engine: Engine, destination: str
) -> tuple[int, str, str | None] | None:
    child = aliased(RemoteBackupCopy)
    newer = aliased(RemoteBackupCopy)
    with Session(engine) as db:
        copy = db.scalars(
            select(RemoteBackupCopy)
            .outerjoin(AccountBackup, AccountBackup.id == RemoteBackupCopy.archive_id)
            .outerjoin(Account, Account.id == RemoteBackupCopy.account_id)
            .where(
                RemoteBackupCopy.destination == destination,
                AccountBackup.id.is_(None),
                or_(
                    RemoteBackupCopy.retry_at.is_(None),
                    RemoteBackupCopy.retry_at <= now(),
                ),
                ~select(child.archive_id)
                .where(
                    child.destination == destination,
                    child.base_archive == RemoteBackupCopy.archive_id,
                )
                .exists(),
                # Keep the last verified offsite recovery point for live accounts,
                # even if local retention has already removed its archive.
                or_(
                    Account.id.is_(None),
                    RemoteBackupCopy.verified.is_(False),
                    select(newer.archive_id)
                    .where(
                        newer.destination == destination,
                        newer.account_id == RemoteBackupCopy.account_id,
                        newer.job_id > RemoteBackupCopy.job_id,
                        newer.verified.is_(True),
                    )
                    .exists(),
                ),
            )
            .order_by(RemoteBackupCopy.job_id)
            .limit(1)
        ).first()
        if copy is not None:
            return copy.account_id, copy.archive_id, copy.file_id
    return None


def _finish_remote_prune(
    engine: Engine,
    target: RemoteConfiguration,
    destination: str,
    archive_id: str,
    deleted: bool,
    authorization_failed: bool,
) -> None:
    with Session(engine) as db, write_transaction(db):
        copy = db.get_one(RemoteBackupCopy, (destination, archive_id))
        if deleted:
            db.delete(copy)
            audit(
                db,
                "backup.remote.prune",
                f"account:{copy.account_id}",
                details={"archive": archive_id},
            )
        else:
            copy.retry_at = now() + REMOTE_PRUNE_RETRY
            if authorization_failed:
                try:
                    _require_remote_target(db, target)
                except RemoteTargetChanged:
                    return
                _set_drive_authorization_failed(db, True)


async def _prune_remote(
    engine: Engine, target: RemoteConfiguration, config: backup_targets.ManagedConfig
) -> bool:
    destination = backup_targets.destination(config)
    item = await run_db_operation(_next_remote_prune, engine, destination)
    if item is None:
        return False
    account_id, archive_id, file_id = item
    authorization_failed = False
    try:
        await _remote_process(
            engine, target, "delete", filename(account_id, archive_id), file_id=file_id
        )
        deleted = True
    except (OSError, TimeoutError) as error:
        logger.warning("Remote backup retention failed (%s)", type(error).__name__)
        deleted = False
        authorization_failed = isinstance(error, backup_targets.DriveAuthorizationError)
    await run_db_operation(
        _finish_remote_prune,
        engine,
        target,
        destination,
        archive_id,
        deleted,
        authorization_failed,
    )
    return True


async def _attempt_upload(
    engine: Engine,
    target: RemoteConfiguration | None,
    managed: backup_targets.ManagedConfig | None,
    item: tuple[int, str, int],
) -> None:
    account_id, archive_id, size = item
    # Reserve enough time for a full base and the archive, including cleanup.
    transfer = (
        _remote_transfer_timeout(target.config, MAX_ARCHIVE_BYTES) if target else 0
    )
    until = now() + timedelta(seconds=2 * (transfer + REMOTE_CONTROL_TIMEOUT) + 120)
    # A cancelled DB await can still commit. Compute the claim value before
    # entering the cleanup scope so it can be released even in that case.
    try:
        if not await run_db_operation(_claim_upload, engine, target, archive_id, until):
            return
        status: RemoteStatus = "disabled"
        authorization_failed = False
        try:
            if target is not None:
                base = await run_db_operation(
                    _read_upload_base, engine, account_id, archive_id
                )
                control = (
                    REMOTE_CONTROL_TIMEOUT
                    if isinstance(managed, backup_targets.DriveConfig)
                    else 0.0
                )
                timeout = _remote_transfer_timeout(target.config, size) + control
                if base is not None:
                    timeout += (
                        _remote_transfer_timeout(target.config, base[2]) + control
                    )
                async with asyncio.timeout(timeout):
                    if managed is not None:
                        if base is not None:
                            await _upload_managed(engine, target, managed, base)
                        await _upload_managed(engine, target, managed, item)
                    elif base is not None:
                        await _upload(engine, target, *base, verify_existing=True)
                        await _upload(engine, target, *item, verify_existing=True)
                    else:
                        await _upload(engine, target, *item)
                    status = "uploaded"
        except (ArchiveNotFound, OSError, TimeoutError) as error:
            status = "failed"
            authorization_failed = isinstance(
                error, backup_targets.DriveAuthorizationError
            )
            logger.warning("Remote backup upload failed (%s)", type(error).__name__)
        await run_db_operation(
            _finish_upload,
            engine,
            target,
            archive_id,
            status,
            retry=managed is not None,
            authorization_failed=authorization_failed,
        )
    finally:
        await run_db_operation(_release_upload, engine, archive_id, until)


def _managed_target(
    target: RemoteConfiguration | None,
) -> backup_targets.ManagedConfig | None:
    config = target.config if target is not None else None
    return (
        config
        if isinstance(config, (backup_targets.FtpConfig, backup_targets.DriveConfig))
        else None
    )


async def _run_upload(engine: Engine, secret: str, item: tuple[int, str, int]) -> None:
    try:
        target = await run_db_operation(_read_remote_config, engine, secret)
        await _attempt_upload(engine, target, _managed_target(target), item)
    except RemoteTargetChanged:
        pass
    except BackupConflict:
        logger.warning("Remote backup configuration could not be read.")
        await asyncio.sleep(REMOTE_POLL_INTERVAL)
    except SQLAlchemyError as error:
        logger.warning(
            "Remote backup queue could not access SQLite (%s)", type(error).__name__
        )
        await asyncio.sleep(REMOTE_POLL_INTERVAL)


async def _run_uploads(engine: Engine, secret: str) -> None:
    active: dict[int, asyncio.Task[None]] = {}
    after_account = 0
    async with asyncio.TaskGroup() as transfers:
        while True:
            active = {
                account: task for account, task in active.items() if not task.done()
            }
            if len(active) < REMOTE_UPLOAD_SLOTS:
                try:
                    item = await run_db_operation(
                        _next_upload, engine, after_account, tuple(active)
                    )
                except SQLAlchemyError as error:
                    logger.warning(
                        "Remote backup queue could not access SQLite (%s)",
                        type(error).__name__,
                    )
                else:
                    if item is not None:
                        after_account = item[0]
                        active[after_account] = transfers.create_task(
                            _run_upload(engine, secret, item)
                        )
                        continue
            if active:
                await asyncio.wait(
                    active.values(),
                    timeout=REMOTE_POLL_INTERVAL,
                    return_when=asyncio.FIRST_COMPLETED,
                )
            else:
                await asyncio.sleep(REMOTE_POLL_INTERVAL)


async def _run_remote_pruning(engine: Engine, secret: str) -> None:
    while True:
        try:
            target = await run_db_operation(_read_remote_config, engine, secret)
            managed = _managed_target(target)
            if (
                target is not None
                and managed is not None
                and await _prune_remote(engine, target, managed)
            ):
                continue
        except RemoteTargetChanged:
            continue
        except BackupConflict:
            logger.warning("Remote backup configuration could not be read.")
        except SQLAlchemyError as error:
            logger.warning(
                "Remote backup queue could not access SQLite (%s)", type(error).__name__
            )
        await asyncio.sleep(REMOTE_POLL_INTERVAL)


async def run_remote(engine: Engine, path: Path, secret: str) -> None:
    path = path.resolve()
    lock_path = path.with_name(f"{path.name}.backup-remote")
    while True:
        try:
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as error:
            logger.error(
                "Remote backup worker could not open its lock (%s)",
                type(error).__name__,
            )
        else:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            except OSError as error:
                logger.error(
                    "Remote backup worker could not acquire its lock (%s)",
                    type(error).__name__,
                )
            else:
                try:
                    await run_db_operation(_recover_uploads, engine)
                except SQLAlchemyError as error:
                    logger.warning(
                        "Remote backup claims could not be recovered (%s)",
                        type(error).__name__,
                    )
                else:
                    async with asyncio.TaskGroup() as workers:
                        workers.create_task(_run_uploads(engine, secret))
                        workers.create_task(_run_remote_pruning(engine, secret))
                    return
            finally:
                os.close(fd)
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


def _pending_offsite(backup: AccountBackup, job: Job) -> bool:
    return backup.remote_status == "pending" and job.status == "ok"


def _prunable(
    rows: list[tuple[AccountBackup, Job]],
    keep: int,
    budget: int,
    current: datetime,
    remote_enabled: bool,
) -> Iterator[AccountBackup]:
    by_id = {backup.id: (backup, job) for backup, job in rows}
    chains: dict[str, set[str]] = {}
    candidates: set[str] = set()
    first_attempts: list[str] = []
    retries: list[str] = []
    for backup, job in rows:
        if backup.removing:
            candidates.add(backup.id)
            continue
        if backup.size_bytes is None:
            if job.created_at < current - timedelta(days=1):
                candidates.add(backup.id)
            continue
        chain = {backup.id}
        if backup.base_archive is not None:
            base = by_id.get(backup.base_archive)
            if (
                base is None
                or base[0].size_bytes is None
                or base[0].removing
                or base[0].base_archive is not None
            ):
                candidates.add(backup.id)
            else:
                chain.add(backup.base_archive)
        chains[backup.id] = chain
        if _pending_offsite(backup, job):
            if not backup.remote_attempted:
                first_attempts.append(backup.id)
            elif remote_enabled and current < (
                (backup.remote_retry_at or job.finished_at or job.created_at)
                + REMOTE_ATTEMPT_WINDOW
            ):
                retries.append(backup.id)

    retained: set[str] = set()
    sizes = {
        backup.id: archive_storage(backup, job)
        for backup, job in rows
        if backup.id in chains
    }
    used = 0
    local_budget = budget

    # Preserve the latest usable local recovery point and its full base.
    for backup, job in rows:
        if backup.id in chains and backup.id not in candidates:
            retained.update(chains[backup.id])
            used = sum(sizes[archive_id] for archive_id in retained)
            local_budget = archive_budget(job, budget)
            break

    # Reserve first attempts and their bases under the configured byte cap.
    # Retries also get a grace period within the ordinary storage budget.
    offsite: set[str] = set()
    for pending, limit in ((first_attempts, budget), (retries, local_budget)):
        for archive_id in pending:
            needed = chains[archive_id] - retained
            size = sum(sizes[item] for item in needed)
            if not needed or used + size <= limit:
                retained.update(needed)
                offsite.update(chains[archive_id])
                used += size
            else:
                candidates.add(archive_id)

    # Apply regular local retention to the remaining points, newest first.
    over_limit = False
    for archive_id, chain in chains.items():
        if archive_id in retained or archive_id in candidates:
            continue
        needed = chain - retained
        size = sum(sizes[item] for item in needed)
        if (
            over_limit
            or len(retained) - len(offsite) + len(needed) > keep
            or used + size > local_budget
        ):
            over_limit = True
            candidates.add(archive_id)
        else:
            retained.update(needed)
            used += size
    for backup, _ in rows:
        if backup.id in candidates and backup.id not in retained:
            yield backup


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
        pruning: list[AccountBackup] = []
        remote_enabled = db.get(Setting, backup_targets.TARGET_SETTING) is not None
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
        for account_id, group in groupby(archives, lambda row: row[0].account_id):
            items = list(group)
            _, _, account, plan, keep = items[0]
            if account is not None and account_id in active:
                continue
            rows = [(backup, job) for backup, job, *_ in items]
            candidates: Iterator[AccountBackup]
            if account is None:
                candidates = (backup for backup, _ in rows)
            else:
                candidates = _prunable(
                    rows,
                    keep if keep is not None else DEFAULT_KEEP,
                    retention_budget(account, plan),
                    current,
                    remote_enabled and not account.deletion_pending,
                )
            # A failed or interrupted physical deletion leaves its row in
            # place. Retry children before ever marking their full base.
            bases = {backup.base_archive for backup, _ in rows}
            pruning.extend(
                backup
                for backup in candidates
                if backup.id not in bases
                and (
                    backup.remote_upload_until is None
                    or backup.remote_upload_until <= current
                )
            )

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
            job = db.get(Job, backup.job_id)
            if job is not None and _pending_offsite(backup, job):
                account = db.get(Account, backup.account_id)
                reason = "account_deleted" if account is None else "local_retention"
                job.result = {
                    **(job.result if isinstance(job.result, dict) else {}),
                    "remote_status": "failed",
                    "remote_error": reason,
                }
                audit(
                    db,
                    "backup.remote.missed",
                    f"account:{backup.account_id}",
                    details={
                        "archive": archive_id,
                        "reason": reason,
                        "attempted": backup.remote_attempted,
                    },
                )
                if account is not None:
                    _notify_offsite_failure(db, account, archive_id)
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
