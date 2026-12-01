import asyncio
import re
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import BaseModel, JsonValue
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.models import Account, Certificate, Job, Site
from lpanel.services.jobs import JobOutcome, enqueue, run_db_operation

ISSUE = "ssl.issue"
PREPARE = "ssl.prepare_issue"
RECOVER = "ssl.recover_issue"
# The agent allows 30 seconds for preflight, 180 for ACME and 30 for install.
ISSUE_RESPONSE_TIMEOUT = 270.0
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


def find_target(db: Session, site_id: int) -> IssueTarget | None:
    row = db.execute(
        select(Site, Account).join(Account).where(Site.id == site_id)
    ).one_or_none()
    if row is None:
        return None
    site, account = row
    if account.deletion_pending or site.pending_action in ("create", "delete"):
        return None
    return IssueTarget(
        site_id=site.id,
        site_created_at=site.created_at,
        account_id=account.id,
        owner_user_id=account.owner_user_id,
        user=account.username,
        domain=site.domain,
    )


def enqueue_issue(
    db: Session, site_id: int, user_id: int | None, ip: str | None
) -> Job | None:
    with db.begin():
        db.connection(execution_options={"sqlite_begin_immediate": True})
        target = find_target(db, site_id)
        if target is None:
            return None
        params = target.model_dump(mode="json")
        candidates = db.scalars(
            select(Job)
            .where(
                Job.kind == ISSUE,
                Job.status.in_(["queued", "running"]),
                Job.params["site_id"].as_integer() == site_id,
            )
            .order_by(Job.id)
        )
        for pending in candidates:
            if all(pending.params.get(key) == value for key, value in params.items()):
                return pending
        params["attempt_id"] = uuid4().hex
        return enqueue(db, ISSUE, params, user_id=user_id, ip=ip)


async def renew_due(agent: AgentClient) -> tuple[dict[str, JsonValue], bool]:
    # The agent bounds each order independently and replies after the batch.
    reply = await agent.call("ssl.renew_due", response_timeout=float("inf"))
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
                target, None, "The agent did not install a certificate for this job."
            )
        return outcome(target, expires_at)
    except AgentError as exc:
        if exc.code in {"validation", "not_found"}:
            return outcome(target, None, ISSUE_ERRORS[exc.code])
        # A conflict can mean an order is still active. Keep inconclusive
        # jobs running until the agent can confirm the outcome.
        return None
