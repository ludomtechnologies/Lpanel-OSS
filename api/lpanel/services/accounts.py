import asyncio
import fcntl
import os
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy import update as sql_update
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentAccountDeleteRefusedError,
    AgentClient,
    AgentNotFoundError,
    AgentProtocolError,
)
from lpanel.db import write_transaction
from lpanel.models import Account, AccountIdSequence, Database, Plan, Site, User
from lpanel.services.audit import audit


class AccountNotFound(Exception):
    pass


class AccountConflict(Exception):
    pass


class AccountValidationError(Exception):
    pass


def list_accounts(db: Session) -> Sequence[Account]:
    return db.scalars(select(Account).order_by(Account.id)).all()


def get(db: Session, account_id: int) -> Account:
    account = db.get(Account, account_id)
    if account is None:
        raise AccountNotFound("Account not found.")
    return account


def _get_plan(db: Session, plan_id: int) -> Plan:
    plan = db.get(Plan, plan_id)
    if plan is None:
        raise AccountNotFound("Plan not found.")
    return plan


def _next_account_id(db: Session) -> int:
    # Preserve the high-water mark, including when the largest account is deleted.
    highest_existing_id = select(
        func.coalesce(func.max(Account.id), 0)
    ).scalar_subquery()
    return db.scalars(
        sql_update(AccountIdSequence)
        .where(AccountIdSequence.id == 1)
        .values(last_id=func.max(AccountIdSequence.last_id, highest_existing_id) + 1)
        .returning(AccountIdSequence.last_id)
    ).one()


@contextmanager
def _account_lock(database_path: Path, username: str) -> Iterator[None]:
    database_path = database_path.resolve()
    key = sha256(
        os.fsencode(database_path.name) + b"\0" + username.encode()
    ).hexdigest()
    path = database_path.with_name(f".lpanel-account-{key}.lock")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AccountConflict(
                "An operation for this account is in progress."
            ) from None
        # The file stays in place so all API processes lock the same inode.
        yield
    finally:
        os.close(fd)


@contextmanager
def _lock_existing_account(
    db: Session, database_path: Path, account_id: int
) -> Iterator[None]:
    with db.begin():
        username = db.scalar(select(Account.username).where(Account.id == account_id))
        if username is None:
            raise AccountNotFound("Account not found.")
    with _account_lock(database_path, username):
        # Callers must reload the account after locking. Its ID is never reused.
        yield


def _require_available(account: Account) -> None:
    if account.deletion_pending:
        raise AccountConflict(
            "Account deletion is pending. Retry deletion to continue."
        )


def create(
    db: Session,
    agent: AgentClient,
    *,
    database_path: Path,
    owner_user_id: int,
    plan_id: int,
    username: str,
    user_id: int,
    ip: str,
) -> Account:
    with _account_lock(database_path, username):
        with write_transaction(db):
            if (
                db.scalar(
                    select(User.id).where(
                        User.id == owner_user_id, User.role == "client"
                    )
                )
                is None
            ):
                raise AccountValidationError(
                    "Account owner must be an existing client."
                )
            disk_mb = _get_plan(db, plan_id).disk_mb
            if not 1 <= disk_mb <= 2**32 - 1:
                raise AccountValidationError(
                    "Plan disk quota must be 1–4,294,967,295 MiB."
                )
            if (
                db.scalar(select(Account.id).where(Account.username == username))
                is not None
            ):
                raise AccountConflict("Account username already exists.")

            account_id = _next_account_id(db)
            details = {
                "username": username,
                "owner_user_id": owner_user_id,
                "plan_id": plan_id,
            }
            audit(
                db,
                "account.create_requested",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details=details,
            )

        asyncio.run(
            agent.call("account.create", {"user": username, "disk_mb": disk_mb})
        )

        with write_transaction(db):
            account = Account(
                id=account_id,
                owner_user_id=owner_user_id,
                plan_id=plan_id,
                username=username,
            )
            db.add(account)
            audit(
                db,
                "account.create",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details=details,
            )
            return account


def update(
    db: Session,
    account_id: int,
    *,
    database_path: Path,
    plan_id: int,
    user_id: int,
    ip: str,
) -> Account:
    with _lock_existing_account(db, database_path, account_id), write_transaction(db):
        account = get(db, account_id)
        _require_available(account)
        plan = _get_plan(db, plan_id)
        previous_plan_id = account.plan_id
        # The agent applies the OS quota at provisioning. There is no quota update RPC.
        account.plan_id = plan.id
        audit(
            db,
            "account.update",
            f"account:{account.id}",
            user_id=user_id,
            ip=ip,
            details={"previous_plan_id": previous_plan_id, "plan_id": plan.id},
        )
        return account


def delete(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    user_id: int,
    ip: str,
) -> None:
    with _lock_existing_account(db, database_path, account_id):
        with write_transaction(db):
            account = get(db, account_id)
            if (
                db.scalar(select(Site.id).where(Site.account_id == account_id).limit(1))
                is not None
                or db.scalar(
                    select(Database.id)
                    .where(Database.account_id == account_id)
                    .limit(1)
                )
                is not None
            ):
                raise AccountConflict(
                    "Remove the account's sites and databases before deleting it."
                )
            username = account.username
            account.deletion_pending = True
            audit(
                db,
                "account.delete_requested",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details={"username": username},
            )

        try:
            result = asyncio.run(agent.call("account.delete", {"user": username}))
        except AgentAccountDeleteRefusedError:
            # The agent confirmed preflight refused deletion of a ready account.
            with write_transaction(db):
                get(db, account_id).deletion_pending = False
            raise
        except AgentNotFoundError:
            # The agent confirms the managed account is absent. This also lets
            # a retry finish after the agent completed a delete but lost its reply.
            pass
        else:
            if (
                not isinstance(result, dict)
                or result.get("user") != username
                or result.get("deleted") is not True
            ):
                raise AgentProtocolError("Agent did not confirm account deletion.")

        with write_transaction(db):
            db.delete(get(db, account_id))
            audit(
                db,
                "account.delete",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details={"username": username},
            )


def suspend(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    user_id: int,
    ip: str,
) -> Account:
    return _set_suspended(
        db,
        agent,
        account_id,
        database_path=database_path,
        suspended=True,
        user_id=user_id,
        ip=ip,
    )


def unsuspend(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    user_id: int,
    ip: str,
) -> Account:
    return _set_suspended(
        db,
        agent,
        account_id,
        database_path=database_path,
        suspended=False,
        user_id=user_id,
        ip=ip,
    )


def _set_suspended(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    suspended: bool,
    user_id: int,
    ip: str,
) -> Account:
    with _lock_existing_account(db, database_path, account_id):
        op = "account.suspend" if suspended else "account.unsuspend"
        with write_transaction(db):
            account = get(db, account_id)
            _require_available(account)
            username = account.username
            audit(
                db, f"{op}_requested", f"account:{account_id}", user_id=user_id, ip=ip
            )

        asyncio.run(agent.call(op, {"user": username}))

        with write_transaction(db):
            account = get(db, account_id)
            account.status = "suspended" if suspended else "active"
            audit(db, op, f"account:{account_id}", user_id=user_id, ip=ip)
            return account
