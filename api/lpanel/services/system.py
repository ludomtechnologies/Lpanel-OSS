import asyncio
import json
import logging
import os
import stat
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConnectionError,
    AgentError,
    AgentProtocolError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.license import release_version
from lpanel.models import Account, Site
from lpanel.services import hosted_config
from lpanel.services.audit import audit

UPDATE_STATUS_FILE = Path("/var/lib/lpanel/update-status.json")
MANUAL_UPDATE_STATUS_FILE = Path("/var/lib/lpanel/manual-update-status.json")
UPDATER_LOCK = Path("/run/lpanel-update.lock")
_UPDATE_STATUS_MAX_BYTES = 64 * 1024
_UPDATER_UID = 0
_ATTEMPT_ID_PATTERN = r"^[0-9a-f]{32}$"
# Leave space below the agent's 1 MiB line limit for the RPC envelope and fields.
_REBUILD_CHUNK_BYTES = 1024 * 1024 - 1024
_REBUILD_SESSION_BYTES = 16 * 1024 * 1024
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
    version: str | None
    health: SystemHealth


class ServiceStatus(BaseModel):
    service: str
    status: str


class ServiceRestart(BaseModel):
    service: str
    restarted: bool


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
        "updated", "up_to_date", "blocked", "failed", "rolled_back", "rollback_failed"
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
    return Updates(
        current_version=release_version(),
        status=read_update_status(
            UPDATE_STATUS_FILE, UpdateStatus, require_updater_owner=True
        ),
        manual_status=read_update_status(
            MANUAL_UPDATE_STATUS_FILE, ManualUpdateStatus, require_updater_owner=True
        ),
        updater_running=updater_running(),
    )


def updater_running() -> bool | None:
    try:
        with open(
            UPDATER_LOCK.with_suffix(".live"),
            "rb",
            buffering=0,
            opener=lambda path, flags: os.open(
                path, flags | os.O_NOFOLLOW | os.O_NONBLOCK
            ),
        ) as signal:
            fd = signal.fileno()
            info = os.fstat(fd)
            if (
                not stat.S_ISFIFO(info.st_mode)
                or info.st_uid != _UPDATER_UID
                or info.st_mode & 0o022
            ):
                return None
            # The updater holds an empty FIFO open for writing. An empty read
            # returns EOF when the last writer exits and EAGAIN while one lives.
            try:
                return False if os.read(fd, 1) == b"" else None
            except BlockingIOError:
                return True
    except FileNotFoundError:
        # An older updater can still hold the lock during a release switch.
        try:
            UPDATER_LOCK.lstat()
        except FileNotFoundError:
            return False
        except OSError:
            pass
    except OSError:
        pass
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
) -> T:
    result = await agent.call(op, params)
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
            select(Account.username, Site.domain, Site.php_version, Site.aliases)
            .join(Account, Site.account_id == Account.id)
            .order_by(Site.id)
        )
        for user, domain, php, aliases in db.execute(sites).yield_per(1000):
            append(
                "sites",
                {"user": user, "domain": domain, "php": php, "aliases": [*aliases]},
            )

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
        return asyncio.run(_apply_rebuild(db, agent, chunks, dry_run))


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

    params["dispatch_deadline_ns"] = hosted_config.record_dispatch(db, agent.timeout)
    try:
        result = await call_agent(agent, "system.rebuild", RebuildPlan, params)
    except AgentError as error:
        # A correlated agent error settles the request. An interrupted or
        # unreadable reply leaves the deadline in place.
        if error.before_dispatch or not isinstance(
            error, (AgentConnectionError, AgentProtocolError, AgentTimeoutError)
        ):
            hosted_config.clear_dispatch(db)
        raise
    hosted_config.clear_dispatch(db)
    return result
