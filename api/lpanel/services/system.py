import asyncio
import json
import logging
import os
import stat
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, JsonValue, StrictBool, ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentError,
    AgentProtocolError,
    AgentValidationError,
)
from lpanel.db import write_transaction
from lpanel.license import release_version
from lpanel.models import Account, Job, Site
from lpanel.services import accounts, hosted_config, hosting_tools, jobs
from lpanel.services.audit import audit
from lpanel.services.auth import utcnow

UPDATE_STATUS_FILE = Path("/var/lib/lpanel/update-status.json")
MANUAL_UPDATE_STATUS_FILE = Path("/var/lib/lpanel/manual-update-status.json")
UPDATE_LOCK_FILE = Path("/run/lpanel-update.lock")
PROC_LOCKS_FILE = Path("/proc/locks")
_UPDATE_STATUS_MAX_BYTES = 64 * 1024
_UPDATER_UID = 0
_ATTEMPT_ID_PATTERN = r"^[0-9a-f]{32}$"
NGINX_RESTART = "nginx.restart"
_NGINX_ACK_TIMEOUT = 30
# Allow the agent's dispatch, systemctl and state verification budgets.
_NGINX_REPLY_TIMEOUT = 650.0
# Leave space below the agent's 1 MiB line limit for the RPC envelope and fields.
_REBUILD_CHUNK_BYTES = 1024 * 1024 - 1024
_REBUILD_SESSION_BYTES = 16 * 1024 * 1024
# Match the agent's queue lifecycle budget and leave room for rollback and I/O.
_REBUILD_APPLY_TIMEOUT = 105.0
_REBUILD_REPLY_TIMEOUT = 180.0
logger = logging.getLogger(__name__)


class Capacity(BaseModel):
    total_bytes: int
    available_bytes: int


class ServiceRecoveryError(BaseModel):
    service: str
    message: str


class SystemHealth(BaseModel):
    status: str
    recovery_errors: list[ServiceRecoveryError]


class SystemInfo(BaseModel):
    distro: str | None
    kernel: str | None
    uptime_seconds: float | None
    load: tuple[float, float, float] | None
    memory: Capacity | None
    disk: Capacity | None
    php_versions: list[str] | None
    php_default: str | None = None
    version: str | None
    health: SystemHealth


class ServiceStatus(BaseModel):
    service: str
    status: str


class ServiceRestart(BaseModel):
    service: str
    restarted: StrictBool


class NginxRestartJob(BaseModel):
    job_id: str


def prepare_nginx_restart(db: Session, user_id: int, ip: str) -> NginxRestartJob:
    with db.begin():
        job = jobs.enqueue(
            db, NGINX_RESTART, {"user_id": user_id}, user_id=user_id, ip=ip
        )
        return NginxRestartJob(job_id=str(job.id))


def acknowledge_nginx_restart(db: Session, job_id: int, user_id: int, ip: str) -> bool:
    with write_transaction(db):
        job = db.get(Job, job_id)
        if (
            job is None
            or job.kind != NGINX_RESTART
            or job.params.get("user_id") != user_id
        ):
            return False
        if job.params.get("acknowledged") is True:
            return True
        if job.status not in ("queued", "running") or _nginx_ack_expired(job):
            return False
        job.params = {**job.params, "acknowledged": True}
        audit(
            db,
            "service.restart",
            "nginx",
            user_id=user_id,
            ip=ip,
            details={
                "confirmed": True,
                "job_id": str(job_id),
            },
        )
        return True


def _nginx_ack_expired(job: Job) -> bool:
    return (utcnow() - job.created_at).total_seconds() >= _NGINX_ACK_TIMEOUT


def _nginx_acknowledged(engine: Engine, job_id: int, *, final: bool = False) -> bool:
    # Serialize the final check with an acknowledgement already committing.
    with Session(engine) as db, write_transaction(db) if final else db.begin():
        job = db.get(Job, job_id)
        return job is not None and job.params.get("acknowledged") is True


async def run_nginx_restart(
    agent: AgentClient, engine: Engine, job: Job
) -> jobs.JobOutcome:
    # Wait for proof that the browser received the job ID through nginx.
    while not await jobs.run_db_operation(_nginx_acknowledged, engine, job.id):
        if _nginx_ack_expired(job):
            # Recheck after the deadline in case acknowledgement committed
            # between the preceding read and the deadline check.
            if not await jobs.run_db_operation(
                _nginx_acknowledged, engine, job.id, final=True
            ):
                return jobs.JobOutcome(
                    error="The browser did not acknowledge the nginx restart in time."
                )
            break
        await asyncio.sleep(0.25)

    try:
        result = await call_agent(
            agent,
            "service.restart",
            ServiceRestart,
            {"service": "nginx", "confirmed": True},
            response_timeout=_NGINX_REPLY_TIMEOUT,
        )
    except AgentError as error:
        return jobs.JobOutcome(error=error.message)
    if result.service != "nginx" or result.restarted is not True:
        return jobs.JobOutcome(error="The agent could not verify the nginx restart.")
    return jobs.JobOutcome(result=result.model_dump())


class ManagedService(BaseModel):
    service: str
    status: str | None
    critical: bool


class ManagedServices(BaseModel):
    services: list[ManagedService]


class ServiceControl(BaseModel):
    service: str
    action: Literal["start", "stop"]


class RebuildPlan(BaseModel):
    create: list[str]
    change: list[str]
    delete: list[str]
    unmanaged: list[str]


class RebuildSession(BaseModel):
    session_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class RebuildAppend(BaseModel):
    next_index: int


class UpdateStatus(BaseModel):
    state: str
    message: str
    current: str
    latest: str
    channel: str
    auto_update: bool
    checked_at: str


class ManualUpdateStatus(UpdateStatus):
    attempt_id: str = Field(pattern=_ATTEMPT_ID_PATTERN)
    state: Literal[
        "updated",
        "up_to_date",
        "blocked",
        "failed",
        "rolled_back",
        "rollback_failed",
        "needs_attention",
    ]


class Updates(BaseModel):
    current_version: str
    status: UpdateStatus | None
    manual_status: ManualUpdateStatus | None
    updater_running: bool | None


class UpdateCheck(BaseModel):
    exit_code: int


class UpdateApply(BaseModel):
    started: bool
    unit: str
    attempt_id: str = Field(pattern=_ATTEMPT_ID_PATTERN)


def read_updates() -> Updates:
    running = updater_running()
    return Updates(
        current_version=release_version(),
        status=read_update_status(
            UPDATE_STATUS_FILE, UpdateStatus, require_updater_owner=True
        ),
        manual_status=read_update_status(
            MANUAL_UPDATE_STATUS_FILE, ManualUpdateStatus, require_updater_owner=True
        ),
        updater_running=running,
    )


def updater_running() -> bool | None:
    try:
        fd = os.open(
            UPDATE_LOCK_FILE.with_suffix(".live"),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
    except FileNotFoundError:
        return _updater_lock_held()
    except OSError:
        return None

    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISFIFO(info.st_mode)
            or info.st_uid != _UPDATER_UID
            or info.st_mode & 0o022
        ):
            return None
        if os.read(fd, 1):
            return None
    except BlockingIOError:
        return True
    except OSError:
        return None
    finally:
        os.close(fd)
    return _updater_lock_held()


def _updater_lock_held() -> bool | None:
    # Inspect the kernel's lock table without opening the root-owned file or
    # briefly taking a lock that would make a concurrent updater exit.
    try:
        info = UPDATE_LOCK_FILE.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != _UPDATER_UID:
        return None

    inode = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
    try:
        with PROC_LOCKS_FILE.open(encoding="ascii") as source:
            for line in source:
                fields = line.split()
                if (
                    len(fields) >= 6
                    and fields[1:4] == ["FLOCK", "ADVISORY", "WRITE"]
                    and fields[5] == inode
                ):
                    return True
        return False
    except OSError:
        return None


def read_update_status[T: UpdateStatus](
    path: Path,
    status_type: type[T],
    *,
    require_updater_owner: bool = False,
    raise_unreadable: bool = False,
) -> T | None:
    try:
        # The API owns the parent directory. Open only a regular status file,
        # without following links or waiting on a substituted FIFO.
        with open(
            path,
            "rb",
            opener=lambda path, flags: os.open(
                path, flags | os.O_NOFOLLOW | os.O_NONBLOCK
            ),
        ) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Update status is not a regular file.")
            if require_updater_owner and (
                info.st_uid != _UPDATER_UID or info.st_mode & 0o022
            ):
                raise ValueError("Manual update status must be owned by the updater.")
            data = source.read(_UPDATE_STATUS_MAX_BYTES + 1)
            if len(data) > _UPDATE_STATUS_MAX_BYTES:
                raise ValueError("Update status exceeds the size limit.")
            return status_type.model_validate_json(data, strict=True)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        if raise_unreadable:
            raise ValueError("Updater status is unreadable.") from None
        logger.warning("Could not read updater status from %s.", path)
    return None


async def call_agent[T: BaseModel](
    agent: AgentClient,
    op: str,
    result_type: type[T],
    params: dict[str, JsonValue] | None = None,
    *,
    response_timeout: float | None = None,
) -> T:
    result = await agent.call(op, params, response_timeout=response_timeout)
    try:
        return result_type.model_validate(result)
    except ValidationError:
        raise AgentProtocolError(f"Invalid response from {op}.") from None


def _rebuild_chunks(db: Session) -> list[dict[str, list[JsonValue]]]:
    chunks: list[dict[str, list[JsonValue]]] = []
    chunk: dict[str, list[JsonValue]] = {"accounts": [], "sites": []}
    empty_bytes = len(b'{"accounts":[],"sites":[]}')
    size = empty_bytes
    completed_bytes = 0

    def append(kind: str, entry: JsonValue) -> None:
        nonlocal chunk, size, completed_bytes
        entry_bytes = len(
            json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode()
        )
        if empty_bytes + entry_bytes > _REBUILD_CHUNK_BYTES:
            raise AgentValidationError(
                "A rebuild entry exceeds the agent's line limit."
            )
        if size + entry_bytes + bool(chunk[kind]) > _REBUILD_CHUNK_BYTES:
            chunks.append(chunk)
            completed_bytes += size
            chunk = {"accounts": [], "sites": []}
            size = empty_bytes
        size += entry_bytes + bool(chunk[kind])
        if completed_bytes + size > _REBUILD_SESSION_BYTES:
            raise AgentValidationError(
                "Rebuild state exceeds the agent's 16 MiB limit."
            )
        chunk[kind].append(entry)

    # Read one SQLite snapshot under the hosted configuration lock. Release
    # the SQLite transaction before waiting on the agent.
    with db.begin():
        if (
            db.scalar(
                select(Site.id).where(Site.pending_operation.is_not(None)).limit(1)
            )
            is not None
        ):
            raise hosted_config.HostedConfigConflict(
                "Retry or reconcile pending site operations before rebuilding."
            )
        accounts = select(Account.username, Account.status).order_by(Account.id)
        for user, status in db.execute(accounts).yield_per(1000):
            append("accounts", {"user": user, "suspended": status == "suspended"})
        sites = (
            select(
                Account.username,
                Site.domain,
                Site.php_version,
                Site.aliases,
                Site.protected_paths,
                Site.site_tools,
            )
            .join(Account, Site.account_id == Account.id)
            .order_by(Site.id)
        )
        for user, domain, php, aliases, protected, rules in db.execute(sites).yield_per(
            1000
        ):
            entry: dict[str, JsonValue] = {
                "user": user,
                "domain": domain,
                "php": php,
                "aliases": [*aliases],
            }
            if protected:
                entry["protected_paths"] = [*protected]
            if rules is not None:
                entry["site_tools"] = rules
            append("sites", entry)

    chunks.append(chunk)
    return chunks


def rebuild(
    db: Session,
    agent: AgentClient,
    *,
    database_path: Path,
    dry_run: bool,
    user_id: int | None,
    ip: str | None,
) -> RebuildPlan:
    with hosted_config.lock(db, database_path, rebuild=True):
        with db.begin():
            to_reconcile = db.execute(
                select(Site.id, Site.domain, Account.username)
                .join(Account, Site.account_id == Account.id)
                .where(
                    Site.pending_site_tools.is_not(None)
                    | (Site.site_tools.is_(None) & Site.protected_paths.is_not(None))
                )
            ).all()
        for site_id, domain, username in to_reconcile:
            hosting_tools.reconcile_site_tools(db, agent, site_id, domain, username)
        chunks = _rebuild_chunks(db)
        with db.begin():
            audit(
                db,
                "system.rebuild",
                "system",
                user_id=user_id,
                ip=ip,
                details={"dry_run": dry_run},
            )
        result = asyncio.run(_apply_rebuild(db, agent, chunks, dry_run))
        if not dry_run:
            accounts.apply_database_connection_limits(db, agent)
        return result


async def _apply_rebuild(
    db: Session,
    agent: AgentClient,
    chunks: list[dict[str, list[JsonValue]]],
    dry_run: bool,
) -> RebuildPlan:
    params: dict[str, JsonValue] = {"dry_run": dry_run}
    if len(chunks) == 1:
        params.update(chunks[0])
    else:
        session = await call_agent(
            agent, "system.rebuild_begin", RebuildSession, {"chunks": len(chunks)}
        )
        for index, chunk in enumerate(chunks):
            reply = await call_agent(
                agent,
                "system.rebuild_append",
                RebuildAppend,
                {**chunk, "session_id": session.session_id, "index": index},
            )
            if reply.next_index != index + 1:
                raise AgentProtocolError("Unexpected rebuild chunk acknowledgement.")
        params["session_id"] = session.session_id

    if dry_run:
        return await call_agent(agent, "system.rebuild", RebuildPlan, params)

    with hosted_config.dispatch(db, _REBUILD_APPLY_TIMEOUT) as deadline:
        params["dispatch_deadline_ns"] = deadline
        return await call_agent(
            agent,
            "system.rebuild",
            RebuildPlan,
            params,
            response_timeout=_REBUILD_REPLY_TIMEOUT,
        )
