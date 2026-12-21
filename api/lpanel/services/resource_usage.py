from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.models import Account
from lpanel.services import accounts, system


class ResourceGroup(BaseModel):
    label: str
    cpu_usec: int | None = Field(ge=0)
    memory_bytes: int | None = Field(ge=0)
    read_bytes: int | None = Field(ge=0)
    write_bytes: int | None = Field(ge=0)
    tasks: int | None = Field(default=None, ge=0)


class ResourceUsage(BaseModel):
    supported: bool
    groups: list[ResourceGroup]


async def report(
    db: Session,
    agent: AgentClient,
    account_id: int,
    requester_id: int,
    *,
    admin: bool = False,
) -> ResourceUsage:
    query = select(Account.username).where(
        Account.id == account_id,
        Account.deletion_pending.is_(False),
    )
    if not admin:
        query = query.where(Account.owner_user_id == requester_id)
    username = db.scalar(query)
    if username is None:
        raise accounts.AccountNotFound("Account not found.")
    db.rollback()
    result = await system.call_agent(
        agent,
        "account.resource_usage",
        ResourceUsage,
        {"user": username, "client_id": requester_id},
        response_timeout=5.0,
    )
    # The username can be reused after deletion, while the account ID cannot.
    if db.scalar(query) != username:
        raise accounts.AccountNotFound("Account not found.")
    return result
