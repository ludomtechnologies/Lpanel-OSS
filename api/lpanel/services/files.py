from collections.abc import AsyncIterable
from pathlib import Path

from anyio import from_thread
from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, User
from lpanel.services import accounts
from lpanel.services.audit import audit

TRANSFER_LIMIT = 16 * 1024 * 1024
TEXT_LIMIT = 64 * 1024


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
    with accounts.lock_existing(db, database_path, account_id, owner_user_id=owner):
        with write_transaction(db) if mutate else db.begin():
            account = accounts.get(db, account_id, owner_user_id=owner)
            accounts.require_available(account)
            if account.status != "active":
                raise accounts.AccountConflict("Hosting account is suspended.")
            if mutate:
                # Record dispatch intent even if the connection drops after the
                # agent applies the mutation. File paths and contents stay out.
                audit(
                    db,
                    f"files.{params['action']}",
                    f"account:{account_id}",
                    user_id=user.id,
                    ip=ip,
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
        return result


def invalid_response(_: ValidationError | ValueError) -> AgentProtocolError:
    return AgentProtocolError("Agent returned an invalid file response.")
