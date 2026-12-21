import asyncio
import json
import logging
import os
import stat
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, JsonValue, ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConnectionError,
    AgentError,
    AgentNotFoundError,
    AgentProtocolError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.db import write_transaction
from lpanel.license import release_version
from lpanel.models import Account, Job, Plan, Site, User
from lpanel.services import accounts, hosted_config, hosting_tools, jobs, waf
from lpanel.services.audit import audit
from lpanel.services.auth import utcnow
from lpanel.services.sites import page_cache_capacity

UPDATE_STATUS_FILE = Path("/var/lib/lpanel/update-status.json")
MANUAL_UPDATE_STATUS_FILE = Path("/var/lib/lpanel/manual-update-status.json")
UPDATE_LOCK_FILE = Path("/run/lpanel-update.lock")
PROC_LOCKS_FILE = Path("/proc/locks")
_UPDATE_STATUS_MAX_BYTES = 64 * 1024
_UPDATER_UID = 0
_ATTEMPT_ID_PATTERN = r"^[0-9a-f]{32}$"
NGINX_RESTART = "nginx.restart"
NGINX_STOP = "nginx.stop"
SERVICE_CONTROL = "service.control"
_NGINX_ACK_TIMEOUT = 30
# Tolerate agent reconnects beyond the agent's 600-second execution deadline.
_SERVICE_RECONNECT_TIMEOUT = 720
_SERVICE_RPC_TIMEOUT = 5.0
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


type ServiceAction = Literal["start", "stop", "restart"]
type NginxDisruptiveAction = Literal["stop", "restart"]
type ServiceOperationStatus = Literal["running", "succeeded", "failed", "timed_out"]


class ServiceOperationAccepted(BaseModel):
    job_id: str


class ServiceOperationView(ServiceOperationAccepted):
    service: str
    action: ServiceAction
    status: ServiceOperationStatus
    error: str | None


class AgentServiceError(BaseModel):
    message: str


class AgentServiceOperation(BaseModel):
    operation_id: int
    status: ServiceOperationStatus
    error: AgentServiceError | None = None


class ServiceOperationBusy(Exception):
    def __init__(self, job_id: int) -> None:
        self.job_id = str(job_id)


def prepare_service_control(
    db: Session,
    service: str,
    action: ServiceAction,
    confirmed: bool,
    user_id: int,
    ip: str,
) -> ServiceOperationAccepted:
    kind = (
        f"nginx.{action}"
        if service == "nginx" and action != "start"
        else SERVICE_CONTROL
    )
    with write_transaction(db):
        target = (Job.kind == SERVICE_CONTROL) & (
            Job.params["service"].as_string() == service
        )
        if service == "nginx":
            target = target | Job.kind.in_((NGINX_RESTART, NGINX_STOP))
        active = db.scalar(
            select(Job.id).where(Job.status.in_(("queued", "running")), target).limit(1)
        )
        if active is not None:
            raise ServiceOperationBusy(active)
        job = jobs.enqueue(
            db,
            kind,
            {
                "service": service,
                "action": action,
                "confirmed": confirmed,
                "user_id": user_id,
                "ip": ip,
            },
            user_id=user_id,
            ip=ip,
            audit_details={"service": service, "action": action},
        )
        return ServiceOperationAccepted(job_id=str(job.id))


def acknowledge_nginx_control(
    db: Session, action: NginxDisruptiveAction, job_id: int, user_id: int, ip: str
) -> bool:
    with write_transaction(db):
        job = db.get(Job, job_id)
        if (
            job is None
            or job.kind != f"nginx.{action}"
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
            f"service.{action}.acknowledge",
            "nginx",
            user_id=user_id,
            ip=ip,
            details={"job_id": str(job_id)},
        )
        return True


def _nginx_ack_expired(job: Job) -> bool:
    return (utcnow() - job.created_at).total_seconds() >= _NGINX_ACK_TIMEOUT


def _nginx_acknowledged(engine: Engine, job_id: int, *, final: bool = False) -> bool:
    # Serialize the final check with an acknowledgement already committing.
    with Session(engine) as db, write_transaction(db) if final else db.begin():
        job = db.get(Job, job_id)
        return job is not None and job.params.get("acknowledged") is True


def _service_target(job: Job) -> tuple[str, ServiceAction] | None:
    if job.kind == NGINX_RESTART:
        return "nginx", "restart"
    if job.kind == NGINX_STOP:
        return "nginx", "stop"
    service, action = job.params.get("service"), job.params.get("action")
    if (
        job.kind == SERVICE_CONTROL
        and isinstance(service, str)
        and (action == "start" or action == "stop" or action == "restart")
    ):
        return service, action
    return None


def get_service_operation(db: Session, job_id: int) -> ServiceOperationView | None:
    with db.begin():
        job = db.get(Job, job_id)
        if job is None or (target := _service_target(job)) is None:
            return None
        service, action = target
        status: ServiceOperationStatus = "running"
        if job.status == "ok":
            status = "succeeded"
        elif job.status == "failed":
            status = (
                "timed_out"
                if (job.result or {}).get("status") == "timed_out"
                else "failed"
            )
        return ServiceOperationView(
            job_id=str(job_id),
            service=service,
            action=action,
            status=status,
            error=job.error,
        )


def _service_outcome(
    job: Job,
    target: tuple[str, ServiceAction],
    status: Literal["succeeded", "failed", "timed_out"],
    error: str | None = None,
) -> jobs.JobOutcome:
    service, action = target

    def persist(db: Session) -> bool:
        user_id, ip = job.params.get("user_id"), job.params.get("ip")
        actor = db.get(User, user_id) if isinstance(user_id, int) else None
        audit(
            db,
            f"service.{action}",
            service,
            user_id=actor.id if actor is not None else None,
            ip=ip if isinstance(ip, str) else None,
            details={"job_id": str(job.id), "status": status, "error": error},
        )
        return True

    return jobs.JobOutcome(result={"status": status}, error=error, persist=persist)


async def run_service_control(
    agent: AgentClient, engine: Engine, job: Job
) -> jobs.JobOutcome:
    target = _service_target(job)
    if target is None:
        return jobs.JobOutcome(error="Invalid service operation.")
    service, action = target
    requires_ack = job.kind in (NGINX_RESTART, NGINX_STOP)
    if requires_ack:
        # Wait for proof that the browser received the job ID through nginx.
        while not await jobs.run_db_operation(_nginx_acknowledged, engine, job.id):
            if _nginx_ack_expired(job):
                if not await jobs.run_db_operation(
                    _nginx_acknowledged, engine, job.id, final=True
                ):
                    return _service_outcome(
                        job,
                        target,
                        "timed_out",
                        f"The browser did not acknowledge the nginx {action} in time.",
                    )
                break
            await asyncio.sleep(0.25)

    try:
        await agent.call(
            f"service.{action}",
            {
                "service": service,
                "confirmed": requires_ack or job.params.get("confirmed") is True,
                "operation_id": job.id,
            },
            response_timeout=_SERVICE_RPC_TIMEOUT,
        )
    except (AgentConnectionError, AgentTimeoutError, AgentProtocolError):
        # A lost submission reply may mean the agent is already running it.
        pass
    except AgentError as error:
        return _service_outcome(job, target, "failed", error.message)
    return jobs.JobOutcome(reconcile=True)


async def reconcile_service_control(
    agent: AgentClient, job: Job
) -> jobs.JobOutcome | None:
    target = _service_target(job)
    if target is None:
        return jobs.JobOutcome(error="Invalid service operation.")
    try:
        result = await call_agent(
            agent,
            "service.operation",
            AgentServiceOperation,
            {"service": target[0], "operation_id": job.id},
            response_timeout=_SERVICE_RPC_TIMEOUT,
        )
        if result.operation_id != job.id:
            raise AgentProtocolError(
                "The agent returned a different service operation."
            )
    except AgentNotFoundError:
        return _service_outcome(
            job,
            target,
            "failed",
            "The agent has no result for this operation. Check the unit state.",
        )
    except (AgentConnectionError, AgentTimeoutError, AgentProtocolError):
        if (utcnow() - job.created_at).total_seconds() < _SERVICE_RECONNECT_TIMEOUT:
            return None
        return _service_outcome(
            job, target, "timed_out", "Could not retrieve the service operation result."
        )
    except AgentError as error:
        return _service_outcome(job, target, "failed", error.message)

    if result.status == "running":
        return None
    if result.status == "timed_out":
        return _service_outcome(
            job,
            target,
            "timed_out",
            "The service operation timed out. Check the unit state.",
        )
    if result.status == "failed":
        message = (
            result.error.message if result.error else "The service operation failed."
        )
        return _service_outcome(job, target, "failed", message)
    return _service_outcome(job, target, "succeeded")


class ManagedService(BaseModel):
    service: str
    status: str | None
    critical: bool


class ManagedServices(BaseModel):
    services: list[ManagedService]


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
    package_job_id: int | None = None,
) -> T:
    if package_job_id is None:
        result = await agent.call(op, params, response_timeout=response_timeout)
    else:
        result = await agent.call(
            op, params, response_timeout=response_timeout, package_job_id=package_job_id
        )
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
                Site.pointers,
                Site.protected_paths,
                Site.site_tools,
                Site.waf,
                Site.page_cache_enabled,
                Site.page_cache_wordpress,
                Plan.disk_mb,
            )
            .join(Account, Site.account_id == Account.id)
            .join(Plan, Account.plan_id == Plan.id)
            .order_by(Site.id)
        )
        for (
            user,
            domain,
            php,
            aliases,
            pointers,
            protected,
            rules,
            waf_policy,
            cache_enabled,
            cache_wordpress,
            disk_mb,
        ) in db.execute(sites).yield_per(1000):
            entry: dict[str, JsonValue] = {
                "user": user,
                "domain": domain,
                "php": php,
                "aliases": [*aliases],
            }
            if pointers:
                entry["pointers"] = [*pointers]
            if protected:
                entry["protected_paths"] = [*protected]
            if rules is not None:
                entry["site_tools"] = rules
            if waf_policy is not None:
                entry["waf"] = waf_policy
            if cache_enabled:
                entry["page_cache_mb"] = page_cache_capacity(disk_mb)
                if cache_wordpress:
                    entry["page_cache_wordpress"] = True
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
        with db.begin():
            pending_waf = db.execute(
                select(Site.id, Site.domain, Account.username)
                .join(Account, Site.account_id == Account.id)
                .where(Site.pending_waf.is_not(None))
            ).all()
        for site_id, domain, username in pending_waf:
            waf.reconcile(db, agent, site_id, domain, username, rebuilding=True)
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
    return await _dispatch_rebuild(db, agent, chunks, dry_run, RebuildPlan)


class PageCacheRebuild(BaseModel):
    applied: Literal[True]


async def apply_page_cache_batch(
    db: Session, agent: AgentClient, entries: list[JsonValue]
) -> None:
    chunks = [
        {"accounts": [], "sites": entries[start : start + 1000]}
        for start in range(0, len(entries), 1000)
    ]
    await _dispatch_rebuild(
        db, agent, chunks, False, PageCacheRebuild, page_cache_only=True
    )


async def _dispatch_rebuild[Result: BaseModel](
    db: Session,
    agent: AgentClient,
    chunks: list[dict[str, list[JsonValue]]],
    dry_run: bool,
    schema: type[Result],
    *,
    page_cache_only: bool = False,
) -> Result:
    params: dict[str, JsonValue] = {"dry_run": dry_run}
    if page_cache_only:
        params["page_cache_only"] = True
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
        return await call_agent(agent, "system.rebuild", schema, params)

    with hosted_config.dispatch(db, _REBUILD_APPLY_TIMEOUT) as deadline:
        params["dispatch_deadline_ns"] = deadline
        return await call_agent(
            agent,
            "system.rebuild",
            schema,
            params,
            response_timeout=_REBUILD_REPLY_TIMEOUT,
        )
