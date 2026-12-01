import json
import logging
import os
import stat
from fcntl import LOCK_NB, LOCK_SH, flock
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError, AgentValidationError
from lpanel.license import release_version
from lpanel.models import Account, Site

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
        status=read_update_status(UPDATE_STATUS_FILE, UpdateStatus),
        manual_status=read_update_status(
            MANUAL_UPDATE_STATUS_FILE, ManualUpdateStatus, require_updater_owner=True
        ),
        updater_running=updater_running(),
    )


def updater_running() -> bool | None:
    # The updater holds an exclusive flock through download, activation and cleanup.
    try:
        with open(
            UPDATER_LOCK,
            "rb",
            opener=lambda path, flags: os.open(
                path, flags | os.O_NOFOLLOW | os.O_NONBLOCK
            ),
        ) as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != _UPDATER_UID:
                return None
            try:
                flock(lock.fileno(), LOCK_SH | LOCK_NB)
            except BlockingIOError:
                return True
            return False
    except FileNotFoundError:
        return False
    except OSError:
        return None


def read_update_status[T: UpdateStatus](
    path: Path, status_type: type[T], *, require_updater_owner: bool = False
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


def rebuild_chunks(db: Session) -> list[dict[str, list[JsonValue]]]:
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

    # Both queries must read the same SQLite snapshot. Finish the transaction
    # before contacting the agent, which can spend time validating or reloading.
    with db.begin():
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


async def rebuild(
    agent: AgentClient, chunks: list[dict[str, list[JsonValue]]], dry_run: bool
) -> RebuildPlan:
    if len(chunks) == 1:
        return await call_agent(
            agent, "system.rebuild", RebuildPlan, {**chunks[0], "dry_run": dry_run}
        )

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
    return await call_agent(
        agent,
        "system.rebuild",
        RebuildPlan,
        {"session_id": session.session_id, "dry_run": dry_run},
    )
