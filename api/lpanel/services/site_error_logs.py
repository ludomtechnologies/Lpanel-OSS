from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentNotFoundError, AgentProtocolError
from lpanel.models import Account, Site
from lpanel.services.monitoring.uptime import eligible_sites

LogSource = Literal["nginx", "php"]
LogLevel = Literal["debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"]
MAX_KIB = 128


class LogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    level: LogLevel
    text: Annotated[str, Field(max_length=8192)]


class SiteErrorLog(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    entries: Annotated[list[LogEntry], Field(max_length=1024)]
    limited: bool


async def read(
    db: Session,
    agent: AgentClient,
    site_id: int,
    owner_id: int | None,
    source: LogSource,
    kib: int,
    level: LogLevel | None,
    search: str,
) -> SiteErrorLog:
    query = (
        eligible_sites()
        .with_only_columns(
            Site.account_id,
            Site.domain,
            Site.created_at,
            Account.username,
            Account.owner_user_id,
        )
        .where(Site.id == site_id)
    )
    if owner_id is not None:
        query = query.where(Account.owner_user_id == owner_id)
    target = db.execute(query).one_or_none()
    if target is None:
        raise AgentNotFoundError("Site not found.")
    db.rollback()
    raw = await agent.call(
        "site.error_logs",
        {
            "user": target.username,
            "domain": target.domain,
            "source": source,
            "kib": kib,
            "level": level,
            "search": search,
        },
        response_timeout=5,
    )
    try:
        result = SiteErrorLog.model_validate(raw)
    except ValidationError:
        raise AgentProtocolError("Invalid site error log response.") from None
    if sum(len(entry.text.encode()) + 1 for entry in result.entries) > kib * 1024:
        raise AgentProtocolError("Site error log response exceeded its budget.")
    if db.execute(query).one_or_none() != target:
        raise AgentNotFoundError("Site not found.")
    return result
