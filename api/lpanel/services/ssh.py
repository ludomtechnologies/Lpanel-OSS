from base64 import b64decode, b64encode
from hashlib import sha256
from secrets import token_hex
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.db import write_transaction
from lpanel.models import Account, AccountSshKey, Job, Plan
from lpanel.services import accounts, jobs, system
from lpanel.services.audit import audit

MAX_KEYS = 32
ENABLE = "ssh.enable"
ED25519_HEADER = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


class ComponentStatus(BaseModel):
    available: bool
    enabled: bool
    recovery_pending: bool


class ComponentView(ComponentStatus):
    pending_job_id: str | None


class EnableAccepted(BaseModel):
    job_id: str


class Enabled(BaseModel):
    enabled: Literal[True]


def pending_job(db: Session) -> str | None:
    job_id = db.scalar(
        select(Job.id)
        .where(Job.kind == ENABLE, Job.status.in_(("queued", "running")))
        .order_by(Job.id)
        .limit(1)
    )
    return str(job_id) if job_id is not None else None


def enqueue_enable(db: Session, user_id: int, ip: str) -> str:
    with write_transaction(db):
        existing = pending_job(db)
        if existing is not None:
            return existing
        return str(jobs.enqueue(db, ENABLE, {}, user_id=user_id, ip=ip).id)


async def enable_component(agent: AgentClient, job: Job) -> jobs.JobOutcome:
    if job.params:
        return jobs.JobOutcome(error="Invalid jailed SSH activation parameters.")
    try:
        result = await system.call_agent(agent, ENABLE, Enabled, response_timeout=215.0)
    except AgentError as error:
        return jobs.JobOutcome(error=error.message)
    return jobs.JobOutcome(result=result.model_dump())


def canonical_key(public_key: str) -> tuple[str, str]:
    line = public_key.strip(" \t\r\n")
    fields = line.split(maxsplit=2)
    if (
        len(fields) < 2
        or fields[0] != "ssh-ed25519"
        or any(ord(char) < 32 and char != "\t" for char in line)
    ):
        raise accounts.AccountValidationError("Enter one OpenSSH Ed25519 public key.")
    try:
        blob = b64decode(fields[1], validate=True)
    except ValueError:
        raise accounts.AccountValidationError(
            "The public key encoding is invalid."
        ) from None
    encoded = b64encode(blob).decode()
    if (
        len(blob) != len(ED25519_HEADER) + 32
        or not blob.startswith(ED25519_HEADER)
        or encoded != fields[1]
    ):
        raise accounts.AccountValidationError("The Ed25519 public key is invalid.")
    fingerprint = b64encode(sha256(blob).digest()).decode().rstrip("=")
    return f"ssh-ed25519 {encoded}", f"SHA256:{fingerprint}"


def list_accounts(
    db: Session, owner_user_id: int
) -> list[tuple[Account, bool, list[AccountSshKey]]]:
    rows = db.execute(
        select(Account, Plan.ssh_enabled, AccountSshKey)
        .join(Plan, Plan.id == Account.plan_id)
        .outerjoin(AccountSshKey, AccountSshKey.account_id == Account.id)
        .where(Account.owner_user_id == owner_user_id)
        .order_by(Account.id, AccountSshKey.label, AccountSshKey.id)
    )
    result: dict[int, tuple[Account, bool, list[AccountSshKey]]] = {}
    for account, enabled, key in rows:
        entry = result.setdefault(account.id, (account, enabled, []))
        if key is not None:
            entry[2].append(key)
    return list(result.values())


def add_key(
    db: Session,
    account_id: int,
    owner_user_id: int,
    label: str,
    public_key: str,
    ip: str,
) -> AccountSshKey:
    with write_transaction(db):
        account = accounts.get(db, account_id, owner_user_id=owner_user_id)
        accounts.require_available(account)
        if account.status != "active":
            raise accounts.AccountConflict("The hosting account is suspended.")
        if not db.scalar(select(Plan.ssh_enabled).where(Plan.id == account.plan_id)):
            raise accounts.AccountConflict("The hosting plan does not allow SSH.")
        canonical, fingerprint = canonical_key(public_key)
        keys = select(AccountSshKey).where(AccountSshKey.account_id == account_id)
        if db.scalar(keys.where(AccountSshKey.fingerprint == fingerprint)) is not None:
            raise accounts.AccountConflict("This public key is already registered.")
        if (
            db.scalar(select(func.count()).select_from(keys.subquery())) or 0
        ) >= MAX_KEYS:
            raise accounts.AccountConflict(
                "This account has reached its SSH key limit."
            )
        key = AccountSshKey(
            id=token_hex(16),
            account_id=account_id,
            label=label,
            public_key=canonical,
            fingerprint=fingerprint,
        )
        db.add(key)
        audit(
            db,
            "ssh.key.add",
            f"account:{account_id}/ssh-key:{key.id}",
            user_id=owner_user_id,
            ip=ip,
        )
    return key


def revoke_key(
    db: Session, account_id: int, owner_user_id: int, key_id: str, ip: str
) -> None:
    with write_transaction(db):
        accounts.get(db, account_id, owner_user_id=owner_user_id)
        key = db.scalar(
            select(AccountSshKey).where(
                AccountSshKey.id == key_id, AccountSshKey.account_id == account_id
            )
        )
        if key is None:
            raise accounts.AccountNotFound("SSH key not found.")
        db.delete(key)
        audit(
            db,
            "ssh.key.revoke",
            f"account:{account_id}/ssh-key:{key.id}",
            user_id=owner_user_id,
            ip=ip,
        )


def authorized_key(db: Session, username: str, fingerprint: str) -> str | None:
    return db.scalar(
        select(AccountSshKey.public_key)
        .join(Account, Account.id == AccountSshKey.account_id)
        .join(Plan, Plan.id == Account.plan_id)
        .where(
            Account.username == username,
            Account.status == "active",
            Account.deletion_pending.is_(False),
            Plan.ssh_enabled.is_(True),
            AccountSshKey.fingerprint == fingerprint,
        )
    )
