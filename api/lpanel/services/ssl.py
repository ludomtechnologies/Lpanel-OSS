import asyncio
import re
from datetime import UTC, datetime, timedelta
from math import ceil
from uuid import uuid4

from pydantic import BaseModel, JsonValue
from sqlalchemy import (
    ColumnElement,
    Engine,
    Integer,
    ScalarSelect,
    and_,
    case,
    cast,
    func,
    literal,
    or_,
    select,
    tuple_,
)
from sqlalchemy.orm import Session, aliased

from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, AuditLog, Certificate, Job, Site, User
from lpanel.services.audit import audit
from lpanel.services.client_budgets import RateLimited
from lpanel.services.jobs import JobOutcome, enqueue, run_db_operation

ISSUE = "ssl.issue"
PREPARE = "ssl.prepare_issue"
RECOVER = "ssl.recover_issue"
# The agent allows 30 seconds for preflight, 180 for ACME and 30 for install.
ISSUE_RESPONSE_TIMEOUT = 270.0
CLIENT_ISSUE_LIMIT = 3
CLIENT_ISSUE_WINDOW = timedelta(days=1)
CLIENT_ISSUE_COOLDOWN = timedelta(minutes=15)
DOMAIN_ORDER_RESERVED = "ssl.domain_order_reserved"
DOMAIN_ORDER_FINISHED = "ssl.domain_order_finished"
PENDING_STATUSES = ("queued", "running")
# SQLite matches these fixed literals against the SSL index expressions.
PENDING_STATUS_LITERALS = tuple(
    literal(status, literal_execute=True) for status in PENDING_STATUSES
)
ISSUE_ERRORS = {
    "conflict": "The site changed or a certificate order is already in progress.",
    "not_found": "The agent could not find the site or account.",
    "validation": "The agent rejected the site configuration.",
    "config_test_failed": "The certificate configuration could not be applied.",
    "command_failed": "The agent could not issue or install the certificate.",
    "connection": "Could not reach the agent.",
    "timeout": "The agent did not confirm certificate installation in time.",
    "protocol": "The agent returned an invalid certificate response.",
}


class IssueTarget(BaseModel):
    site_id: int
    site_created_at: datetime
    account_id: int
    owner_user_id: int
    user: str
    domain: str


def latest_client_job() -> ScalarSelect[int]:
    # The generated target columns are populated only for SSL issuance jobs.
    pending = Job.status.in_(PENDING_STATUS_LITERALS)
    return (
        select(Job.id)
        .where(
            Job.account_id == Site.account_id,
            Job.ssl_site_id == Site.id,
            Job.ssl_domain == Site.domain,
        )
        .correlate(Site)
        .order_by(pending.desc(), Job.id.desc())
        .limit(1)
        .scalar_subquery()
    )


def pending_issue() -> ColumnElement[bool]:
    # Build the target set once using the pending SSL index. Admin jobs record
    # their target account only in params until a client adopts the job.
    pending_targets = select(
        Job.params["site_id"].as_integer(),
        func.coalesce(Job.account_id, Job.params["account_id"].as_integer()),
        Job.params["domain"].as_string(),
    ).where(
        Job.kind == literal(ISSUE, literal_execute=True),
        Job.status.in_(PENDING_STATUS_LITERALS),
    )
    matches = tuple_(Site.id, Site.account_id, Site.domain).in_(pending_targets)
    return case((matches, True), else_=False)


def find_target(
    db: Session, site_id: int, *, owner_user_id: int | None = None
) -> IssueTarget | None:
    query = select(Site, Account).join(Account).where(Site.id == site_id)
    if owner_user_id is not None:
        query = query.where(Account.owner_user_id == owner_user_id)
    row = db.execute(query).one_or_none()
    if row is None:
        return None
    site, account = row
    if (
        account.status == "suspended"
        or account.deletion_pending
        or site.pending_action in ("create", "delete")
    ):
        return None
    return IssueTarget(
        site_id=site.id,
        site_created_at=site.created_at,
        account_id=account.id,
        owner_user_id=account.owner_user_id,
        user=account.username,
        domain=site.domain,
    )


def _check_client_issuance(
    db: Session, user_id: int, site_jobs: ColumnElement[bool]
) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    window_start = now - CLIENT_ISSUE_WINDOW
    # The enqueue audit records the original requester, even if a site's
    # account was deleted or a client has adopted an administrator's job.
    rows = db.execute(
        select(Job.status, Job.created_at, Job.finished_at)
        .select_from(AuditLog)
        .join(Job, Job.id == cast(func.substr(AuditLog.target, 5), Integer))
        .where(
            AuditLog.user_id == user_id,
            AuditLog.action == "job.enqueue",
            AuditLog.target.startswith("job:"),
            Job.kind == ISSUE,
            or_(
                Job.status.in_(PENDING_STATUSES),
                Job.created_at > window_start,
                Job.finished_at > now - CLIENT_ISSUE_COOLDOWN,
            ),
        )
    )
    recent = []
    next_attempt = now
    for status, created_at, finished_at in rows:
        if status in PENDING_STATUSES:
            raise RateLimited("A certificate request is already pending.", 60)
        if created_at > window_start:
            recent.append(created_at)
        next_attempt = max(
            next_attempt, (finished_at or created_at) + CLIENT_ISSUE_COOLDOWN
        )
    finished = aliased(AuditLog)
    for created_at, finished_at in db.execute(
        select(AuditLog.created_at, finished.created_at)
        .outerjoin(
            finished,
            (finished.user_id == user_id)
            & (finished.action == DOMAIN_ORDER_FINISHED)
            & (finished.target == AuditLog.target),
        )
        .where(
            AuditLog.user_id == user_id,
            AuditLog.action == DOMAIN_ORDER_RESERVED,
            AuditLog.created_at > window_start,
        )
    ):
        recent.append(created_at)
        # An interrupted request can still finish on the agent. Allow for
        # connection and issuance before starting its cooldown.
        completion = finished_at or created_at + timedelta(minutes=5)
        next_attempt = max(next_attempt, completion + CLIENT_ISSUE_COOLDOWN)
    if len(recent) >= CLIENT_ISSUE_LIMIT:
        expires_at = sorted(recent)[-CLIENT_ISSUE_LIMIT] + CLIENT_ISSUE_WINDOW
        next_attempt = max(next_attempt, expires_at)
    last_site_completion = db.scalar(
        select(func.max(Job.finished_at)).where(
            site_jobs, Job.finished_at > now - CLIENT_ISSUE_COOLDOWN
        )
    )
    if last_site_completion is not None:
        next_attempt = max(next_attempt, last_site_completion + CLIENT_ISSUE_COOLDOWN)
    if next_attempt > now:
        raise RateLimited(
            "Certificate issuance limit reached. Retry later.",
            ceil((next_attempt - now).total_seconds()),
        )


def _site_jobs(site_id: int) -> ColumnElement[bool]:
    return and_(Job.kind == ISSUE, Job.params["site_id"].as_integer() == site_id)


def reserve_client_domain_order(
    db: Session, user_id: int, site_id: int, ip: str
) -> str:
    """Reserve an inline order in the transaction that records its domain edit."""
    site_jobs = _site_jobs(site_id)
    if (
        db.scalar(
            select(Job.id).where(site_jobs, Job.status.in_(PENDING_STATUSES)).limit(1)
        )
        is not None
    ):
        raise RateLimited("A certificate request is already pending.", 60)
    _check_client_issuance(db, user_id, site_jobs)
    target = f"certificate-order:{uuid4().hex}"
    audit(
        db,
        DOMAIN_ORDER_RESERVED,
        target,
        user_id=user_id,
        ip=ip,
        details={"site_id": site_id},
    )
    return target


def finish_client_domain_order(db: Session, target: str, user_id: int, ip: str) -> None:
    with write_transaction(db):
        audit(db, DOMAIN_ORDER_FINISHED, target, user_id=user_id, ip=ip)


def enqueue_issue(
    db: Session, site_id: int, user: User | None, ip: str | None
) -> Job | None:
    owner_id = user.id if user is not None and user.role == "client" else None
    with write_transaction(db):
        target = find_target(db, site_id, owner_user_id=owner_id)
        if target is None:
            return None
        params = target.model_dump(mode="json")
        site_jobs = _site_jobs(site_id)
        candidates = db.scalars(
            select(Job)
            .where(
                site_jobs,
                Job.status.in_(PENDING_STATUSES),
            )
            .order_by(Job.id)
        )
        for pending in candidates:
            if all(pending.params.get(key) == value for key, value in params.items()):
                if owner_id is not None and pending.account_id is None:
                    # A client can track an existing issuance for their site.
                    pending.account_id = target.account_id
                    audit(
                        db,
                        "ssl.issue_requested",
                        f"job:{pending.id}",
                        user_id=owner_id,
                        ip=ip,
                    )
                return pending
            if owner_id is not None:
                raise RateLimited("A certificate request is already pending.", 60)
        if owner_id is not None:
            _check_client_issuance(db, owner_id, site_jobs)
        params["attempt_id"] = uuid4().hex
        return enqueue(
            db,
            ISSUE,
            params,
            account_id=target.account_id if owner_id is not None else None,
            user_id=user.id if user is not None else None,
            ip=ip,
        )


async def renew_due(
    agent: AgentClient, *, response_timeout: float
) -> tuple[dict[str, JsonValue], bool]:
    reply = await agent.call("ssl.renew_due", response_timeout=response_timeout)
    if isinstance(reply, dict):
        results = reply.get("results")
        if isinstance(results, list) and all(
            isinstance(item, dict) and item.get("status") in ("renewed", "failed")
            for item in results
        ):
            return reply, any(
                isinstance(item, dict) and item["status"] == "failed"
                for item in results
            )
    raise AgentProtocolError("invalid agent response")


def target_is_current(engine: Engine, target: IssueTarget) -> bool:
    with Session(engine) as db:
        return find_target(db, target.site_id) == target


def record_outcome(
    db: Session, target: IssueTarget, expires_at: datetime | None, error: str | None
) -> bool:
    if find_target(db, target.site_id) != target:
        return False
    certificate = db.scalar(
        select(Certificate).where(Certificate.site_id == target.site_id)
    )
    if certificate is None:
        certificate = Certificate(site_id=target.site_id)
        db.add(certificate)
    if expires_at is not None:
        certificate.expires_at = expires_at.replace(tzinfo=None)
        site = db.get_one(Site, target.site_id)
        site.ssl_enabled = True
    certificate.last_error = error
    return True


def parse_timestamp(result: object, field: str) -> datetime:
    if isinstance(result, dict) and isinstance(result.get(field), str):
        try:
            timestamp = datetime.fromisoformat(result[field])
            if timestamp.tzinfo is not None:
                return timestamp.astimezone(UTC)
        except (ValueError, OverflowError):
            pass
    raise AgentProtocolError(f"Invalid certificate timestamp {field}.")


def save_attempt(engine: Engine, job_id: int, attempt_id: str) -> None:
    with Session(engine) as db, db.begin():
        db.connection(execution_options={"sqlite_begin_immediate": True})
        stored = db.get_one(Job, job_id)
        stored.params = {**stored.params, "attempt_id": attempt_id}


def outcome(
    target: IssueTarget, expires_at: datetime | None, error: str | None = None
) -> JobOutcome:
    return JobOutcome(
        result={"expires_at": expires_at.isoformat()}
        if expires_at is not None
        else None,
        error=error,
        persist=lambda db: record_outcome(db, target, expires_at, error),
    )


def agent_params(target: IssueTarget, job: Job) -> dict[str, JsonValue]:
    params: dict[str, JsonValue] = {"user": target.user, "domain": target.domain}
    if "attempt_id" in job.params:
        attempt = job.params["attempt_id"]
        if (
            not isinstance(attempt, str)
            or re.fullmatch(r"[0-9a-f]{32}", attempt) is None
        ):
            raise ValueError("Invalid certificate attempt ID.")
        params["attempt_id"] = attempt
    return params


async def issue(agent: AgentClient, engine: Engine, job: Job) -> JobOutcome:
    try:
        target = IssueTarget.model_validate(job.params)
        params = agent_params(target, job)
    except ValueError:
        return JobOutcome(error="Invalid certificate job parameters.")
    if not await asyncio.to_thread(target_is_current, engine, target):
        return JobOutcome(error="Site changed or was removed before issuance.")

    if "attempt_id" not in params:
        # Jobs queued before attempt tracking must persist an ID before RPCs.
        attempt_id = uuid4().hex
        await run_db_operation(save_attempt, engine, job.id, attempt_id)
        job.params = {**job.params, "attempt_id": attempt_id}
        params["attempt_id"] = attempt_id
    try:
        if await agent.call(PREPARE, params) is not None:
            raise AgentProtocolError("Invalid certificate preparation reply.")
    except AgentError as exc:
        # Preparation alone cannot install a certificate.
        return outcome(
            target, None, ISSUE_ERRORS.get(exc.code, "Certificate preparation failed.")
        )

    if not await asyncio.to_thread(target_is_current, engine, target):
        return JobOutcome(error="Site changed or was removed before issuance.")

    try:
        expires_at = parse_timestamp(
            await agent.call(ISSUE, params, response_timeout=ISSUE_RESPONSE_TIMEOUT),
            "expires_at",
        )
    except AgentError as exc:
        error = ISSUE_ERRORS.get(exc.code, "Certificate issuance failed.")
        if exc.code in {"connection", "timeout", "protocol", "internal"}:
            return JobOutcome(error=error, reconcile=True)
        return outcome(target, None, error)
    return outcome(target, expires_at)


async def recover(agent: AgentClient, engine: Engine, job: Job) -> JobOutcome | None:
    try:
        target = IssueTarget.model_validate(job.params)
        params = agent_params(target, job)
    except ValueError:
        return JobOutcome(error="Invalid certificate job parameters.")
    if not await asyncio.to_thread(target_is_current, engine, target):
        return JobOutcome(error="Site changed or was removed before recovery.")
    try:
        result = await agent.call(RECOVER, params)
        expires_at = None
        if result != {"expires_at": None}:
            expires_at = parse_timestamp(result, "expires_at")
            if "attempt_id" not in params and parse_timestamp(
                result, "installed_at"
            ) < job.created_at.replace(tzinfo=UTC):
                expires_at = None
        if expires_at is None:
            return outcome(
                target,
                None,
                job.error or "The agent did not install a certificate for this job.",
            )
        return outcome(target, expires_at)
    except AgentError as exc:
        if exc.code in {"validation", "not_found"}:
            return outcome(target, None, ISSUE_ERRORS[exc.code])
        # A conflict can mean an order is still active. Keep inconclusive
        # jobs running until the agent can confirm the outcome.
        return None
