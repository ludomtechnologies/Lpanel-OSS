from collections import Counter
from collections.abc import AsyncIterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock

from anyio import from_thread
from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, User
from lpanel.services import accounts
from lpanel.services.audit import actor_key_id, audit

TRANSFER_LIMIT = 16 * 1024 * 1024
TEXT_LIMIT = 64 * 1024
DOWNLOAD_ACCOUNT_LIMIT = 2
DOWNLOAD_LIMIT = 8
DOWNLOAD_BYTE_LIMIT = 64 * 1024 * 1024
_download_lock = Lock()
_account_downloads: Counter[int] = Counter()
_download_count = 0
_download_bytes = 0


class DownloadsBusy(Exception):
    pass


class DownloadReservation:
    def __init__(self) -> None:
        self.bytes = TRANSFER_LIMIT

    def set_size(self, size: int) -> None:
        global _download_bytes
        with _download_lock:
            _download_bytes -= self.bytes - size
            self.bytes = size


@contextmanager
def reserve_download(account_id: int) -> Iterator[DownloadReservation]:
    global _download_count, _download_bytes
    # Reserve the full decoded transfer cap before asking the agent for data.
    # Once decoded, only the actual response size stays charged.
    reservation = DownloadReservation()
    with _download_lock:
        if (
            _account_downloads[account_id] >= DOWNLOAD_ACCOUNT_LIMIT
            or _download_count >= DOWNLOAD_LIMIT
            or _download_bytes + reservation.bytes > DOWNLOAD_BYTE_LIMIT
        ):
            raise DownloadsBusy
        _account_downloads[account_id] += 1
        _download_count += 1
        _download_bytes += reservation.bytes
    try:
        yield reservation
    finally:
        with _download_lock:
            _download_count -= 1
            _download_bytes -= reservation.bytes
            _account_downloads[account_id] -= 1
            if not _account_downloads[account_id]:
                del _account_downloads[account_id]


def require_active_account(db: Session, account_id: int, owner: int | None) -> Account:
    account = accounts.get(db, account_id, owner_user_id=owner)
    accounts.require_available(account)
    if account.status != "active":
        raise accounts.AccountConflict("Hosting account is suspended.")
    return account


def list_accounts(db: Session, user: User) -> list[Account]:
    query = select(Account).where(
        Account.status == "active", Account.deletion_pending.is_(False)
    )
    if user.role == "client":
        query = query.where(Account.owner_user_id == user.id)
    return list(db.scalars(query.order_by(Account.username)))


def execute(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    user: User,
    ip: str,
    params: dict[str, JsonValue],
    *,
    mutate: bool = False,
    chunks: AsyncIterable[bytes] | None = None,
) -> dict[str, JsonValue]:
    owner = user.id if user.role == "client" else None
    action = f"files.{params['action']}"
    target = f"account:{account_id}"
    with accounts.lock_existing(db, database_path, account_id, owner_user_id=owner):
        with write_transaction(db) if mutate else db.begin():
            account = require_active_account(db, account_id, owner)
            if mutate:
                # Record dispatch intent even if the connection drops after the
                # agent applies the mutation. File paths and contents stay out.
                audit(
                    db,
                    action,
                    target,
                    user_id=user.id,
                    ip=ip,
                    dispatch=True,
                )

        async def send() -> JsonValue:
            if chunks is not None:
                return await agent.call(
                    "files.upload",
                    {**params, "user": account.username},
                    file_chunks=chunks,
                )
            return await agent.call(
                "files.manage", {**params, "user": account.username}
            )

        result = from_thread.run(send)
        if not isinstance(result, dict) or (mutate and result):
            raise AgentProtocolError("Agent returned an invalid file response.")
        if mutate and actor_key_id(user.id) is not None:
            with write_transaction(db):
                audit(db, action, target, user_id=user.id, ip=ip)
        return result


def invalid_response(_: ValidationError | ValueError) -> AgentProtocolError:
    return AgentProtocolError("Agent returned an invalid file response.")
