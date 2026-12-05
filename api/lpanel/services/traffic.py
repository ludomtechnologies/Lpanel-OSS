from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import Select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentNotFoundError
from lpanel.models import Account, Site
from lpanel.services.monitoring.uptime import eligible_sites


class TrafficSiteNotFound(Exception):
    pass


class TrafficUnavailable(Exception):
    pass


class TrafficSite(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str = Field(coerce_numbers_to_str=True)
    domain: str


class TrafficCounts(BaseModel):
    hits: int
    pages: int
    visits: int
    bytes: int


class TrafficRank(BaseModel):
    label: str
    count: int


class TrafficReport(BaseModel):
    month: str
    collected_at: int | None
    processed_through: int | None = None
    totals: TrafficCounts
    unique_visitors: int
    visits_approximate: bool
    days: dict[str, TrafficCounts]
    top_pages: list[TrafficRank]
    referrers: list[TrafficRank]
    user_agents: list[TrafficRank]
    countries: list[TrafficRank] | None
    statuses: dict[str, int]


def traffic_sites(owner_id: int | None) -> Select[tuple[Site]]:
    query = eligible_sites()
    if owner_id is not None:
        query = query.where(Account.owner_user_id == owner_id)
    return query


async def report(
    db: Session,
    agent: AgentClient,
    site_id: int,
    month: str | None,
    owner_id: int | None,
) -> TrafficReport:
    month = month or datetime.now(UTC).strftime("%Y-%m")
    query = (
        traffic_sites(owner_id)
        .with_only_columns(Site.account_id, Account.username, Site.domain)
        .where(Site.id == site_id)
    )
    target = db.execute(query).one_or_none()
    if target is None:
        raise TrafficSiteNotFound
    db.rollback()
    # The agent limits concurrent reads by authenticated client across accounts.
    try:
        result = TrafficReport.model_validate(
            await agent.call(
                "traffic.report",
                {
                    "user": target.username,
                    "domain": target.domain,
                    "month": month,
                    "client_id": owner_id,
                },
                response_timeout=5.0,
            )
        )
    except AgentNotFoundError:
        raise TrafficSiteNotFound from None
    except (AgentError, ValidationError):
        raise TrafficUnavailable from None
    if result.month != month:
        raise TrafficUnavailable
    # A site can be removed or reassigned while the RPC is in flight.
    if db.execute(query).one_or_none() != target:
        raise TrafficSiteNotFound
    return result
