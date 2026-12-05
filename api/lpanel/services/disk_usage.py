from datetime import UTC, datetime
from pathlib import Path

from anyio import from_thread
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError
from lpanel.models import Account
from lpanel.services import accounts


class DiskUsageAccount(BaseModel):
    id: str
    username: str


class Usage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bytes: int = Field(ge=0, strict=True)
    inodes: int = Field(ge=0, strict=True)


class UsageDirectory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parent: int | None = Field(ge=0)
    name: str = Field(min_length=1, max_length=255)
    usage: Usage


class UsageTotal(BaseModel):
    total: Usage
    complete: bool
    measured_at: datetime


class UsageBrowse(UsageTotal):
    directories: list[UsageDirectory]
    directories_truncated: bool


class Scan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: Usage
    complete: bool
    directories: list[UsageDirectory] = Field(max_length=1024)
    directories_truncated: bool


class Measurement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan: Scan
    measured_at: int = Field(ge=0, le=253402300799, strict=True)


def list_accounts(db: Session, owner: int | None) -> list[DiskUsageAccount]:
    query = select(Account.id, Account.username).where(
        Account.deletion_pending.is_(False)
    )
    if owner is not None:
        query = query.where(Account.owner_user_id == owner)
    return [
        DiskUsageAccount(id=str(id), username=username)
        for id, username in db.execute(query.order_by(Account.username))
    ]


def measure(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    owner: int | None,
) -> UsageBrowse:
    with accounts.lock_existing(db, database_path, account_id, owner_user_id=owner):
        with db.begin():
            account = accounts.get(db, account_id, owner_user_id=owner)
            accounts.require_available(account)
            username = account.username

        async def request() -> Measurement:
            result = await agent.call("account.disk_usage", {"user": username})
            try:
                return Measurement.model_validate(result)
            except ValidationError:
                raise AgentProtocolError("Invalid disk usage measurement.") from None

        result = from_thread.run(request)
    scan = result.scan
    if any(
        row.parent is not None and row.parent >= index
        for index, row in enumerate(scan.directories)
    ):
        raise AgentProtocolError("Invalid disk usage directory hierarchy.")
    return UsageBrowse(
        total=scan.total,
        complete=scan.complete,
        directories=scan.directories,
        directories_truncated=scan.directories_truncated,
        measured_at=datetime.fromtimestamp(result.measured_at, UTC),
    )
