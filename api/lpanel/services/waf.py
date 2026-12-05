from asyncio import run
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConflictError,
    AgentError,
    AgentNotFoundError,
    AgentProtocolError,
)
from lpanel.db import write_transaction
from lpanel.models import Account, Job, Site
from lpanel.services import accounts, client_budgets, hosted_config, jobs, sites, system
from lpanel.services.audit import audit

ENABLE = "waf.enable"
Mode = Literal["off", "detection_only", "on"]
RuleId = Annotated[int, Field(strict=True, ge=900000, le=999999)]


class WafSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Mode
    paranoia_level: int = Field(strict=True, ge=1, le=4)
    exclusions: list[RuleId] = Field(max_length=50)


class WafPolicy(WafSettings):
    log_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class WafComponent(BaseModel):
    enabled: bool


class WafComponentStatus(WafComponent):
    unavailable_reason: str | None


class WafComponentView(WafComponentStatus):
    pending_job_id: str | None


class WafEnableJob(BaseModel):
    job_id: str


class WafState(WafComponent):
    policy: WafPolicy | None
    inactive_reason: str | None = None


class WafSiteView(WafComponent):
    settings: WafSettings
    inactive_reason: str | None


class WafAuditEntry(BaseModel):
    time: str
    client_ip: IPvAnyAddress | None
    method: str
    path: str
    status: int | None
    rule_ids: list[int]


class WafAudit(BaseModel):
    entries: list[WafAuditEntry]


def pending_job(db: Session) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == ENABLE, Job.status.in_(("queued", "running")))
        .order_by(Job.id)
        .limit(1)
    )


def enqueue(db: Session, actor: int, ip: str) -> str:
    with write_transaction(db):
        job = pending_job(db)
        if job is None:
            job = jobs.enqueue(
                db,
                ENABLE,
                {},
                user_id=actor,
                ip=ip,
                audit_details={"component": "modsecurity"},
            )
        return str(job.id)


async def run_enable(agent: AgentClient, _job: Job) -> jobs.JobOutcome:
    try:
        result = await system.call_agent(agent, ENABLE, WafComponent)
    except AgentError as error:
        return jobs.JobOutcome(error=error.message)
    if not result.enabled:
        return jobs.JobOutcome(error="The agent did not enable ModSecurity.")
    return jobs.JobOutcome(result=result.model_dump())


def _owned_site(db: Session, site_id: int, owner: int) -> tuple[Site, Account]:
    row = db.execute(
        select(Site, Account)
        .join(Account, Site.account_id == Account.id)
        .where(Site.id == site_id, Account.owner_user_id == owner)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None:
        raise sites.SiteNotFound("Site not found.")
    site, account = row
    accounts.require_available(account)
    if site.pending_operation is not None:
        raise sites.SiteConflict("Wait for the pending site operation to finish.")
    return site, account


@contextmanager
def _lock_site(
    db: Session, database_path: Path, site_id: int, owner: int
) -> Iterator[tuple[Site, Account]]:
    with db.begin():
        site, _ = _owned_site(db, site_id, owner)
        account_id = site.account_id
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(db, database_path, account_id, owner_user_id=owner),
    ):
        with db.begin():
            site, account = _owned_site(db, site_id, owner)
            if site.account_id != account_id:
                raise sites.SiteConflict("The hosting account for this site changed.")
        yield site, account


def reconcile(
    db: Session,
    agent: AgentClient,
    site_id: int,
    domain: str,
    username: str,
    *,
    rebuilding: bool = False,
) -> WafState:
    try:
        state = run(
            system.call_agent(
                agent, "site.waf", WafState, {"user": username, "domain": domain}
            )
        )
    except AgentNotFoundError:
        if not rebuilding:
            raise
        state = WafState(enabled=False, policy=None)
    with write_transaction(db):
        site = db.get(Site, site_id)
        if site is None:
            raise sites.SiteNotFound("Site not found.")
        observed = state.policy.model_dump(mode="json") if state.policy else None
        if site.pending_waf is not None and observed == site.pending_waf:
            site.waf = observed
        elif observed != site.waf and not rebuilding:
            raise AgentConflictError(
                "The applied WAF policy differs from the saved policy. Rebuild the site configuration before editing."
            )
        site.pending_waf = None
    return state


def _view(state: WafState) -> WafSiteView:
    settings = (
        WafSettings.model_validate(state.policy.model_dump(exclude={"log_id"}))
        if state.policy
        else WafSettings(mode="off", paranoia_level=1, exclusions=[])
    )
    return WafSiteView(
        enabled=state.enabled, settings=settings, inactive_reason=state.inactive_reason
    )


def site_settings(
    db: Session, agent: AgentClient, database_path: Path, site_id: int, owner: int
) -> WafSiteView:
    with _lock_site(db, database_path, site_id, owner) as (site, account):
        return _view(reconcile(db, agent, site_id, site.domain, account.username))


def site_audit(
    db: Session, agent: AgentClient, database_path: Path, site_id: int, owner: int
) -> WafAudit:
    with _lock_site(db, database_path, site_id, owner) as (site, account):
        with write_transaction(db):
            client_budgets.reserve(db, account.id, "waf_audit")
        return run(
            system.call_agent(
                agent,
                "site.waf_audit",
                WafAudit,
                {"user": account.username, "domain": site.domain},
            )
        )


def save_settings(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    owner: int,
    settings: WafSettings,
    ip: str,
) -> WafSiteView:
    if len(settings.exclusions) != len(set(settings.exclusions)):
        raise sites.SiteValidationError("Each excluded rule ID must be distinct.")
    with _lock_site(db, database_path, site_id, owner) as (site, account):
        if account.status != "active":
            raise sites.SiteConflict("Only active sites can change WAF settings.")
        domain, username = site.domain, account.username
        state = reconcile(db, agent, site_id, domain, username)
        if not state.enabled:
            raise AgentConflictError(
                "The server administrator must enable ModSecurity first."
            )
        policy = WafPolicy(
            mode=settings.mode,
            paranoia_level=settings.paranoia_level,
            exclusions=sorted(settings.exclusions),
            log_id=state.policy.log_id if state.policy else uuid4().hex,
        )
        with write_transaction(db):
            client_budgets.reserve(db, account.id, "waf_settings")
            audit(
                db,
                "site.waf.update",
                f"site:{site_id}",
                user_id=owner,
                ip=ip,
                details=policy.model_dump(exclude={"log_id"}),
            )
            site.pending_waf = policy.model_dump(mode="json")
        with hosted_config.dispatch(db, agent.timeout) as cutoff:
            result = run(
                system.call_agent(
                    agent,
                    "site.set_waf",
                    WafState,
                    {
                        "user": username,
                        "domain": domain,
                        "policy": policy.model_dump(mode="json"),
                        "dispatch_deadline_ns": cutoff,
                    },
                )
            )
        if result.policy != policy:
            raise AgentProtocolError("The agent returned unexpected WAF settings.")
        with write_transaction(db):
            site.waf = site.pending_waf
            site.pending_waf = None
        return _view(result)
