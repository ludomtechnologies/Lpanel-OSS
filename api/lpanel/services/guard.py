import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import NAMESPACE_OID, uuid4, uuid5

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    ValidationError,
)
from sqlalchemy import Engine, and_, func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConflictError,
    AgentError,
    AgentNotFoundError,
    AgentProtocolError,
)
from lpanel.db import write_transaction
from lpanel.models import Account, AuditLog, GuardAlert, Job, OutboxEmail, Setting, User
from lpanel.services.audit import audit
from lpanel.services.jobs import JobOutcome, enqueue, run_db_operation

SCAN = "guard.scan"
AUTO_QUARANTINE = "guard.auto_quarantine"
SETTING = "guard_policy"
UPLOAD_SETTING = "guard_on_upload"
POLL_SECONDS = 60
SCAN_SLICE_SECONDS = 30
UPLOAD_ALERT_TIMEOUT = 2.0
HTTP_RPC_LIMIT = 4
SCHEDULE_QUEUE_SIZE = 32
PENDING = ("queued", "running")
logger = logging.getLogger(__name__)

GuardId = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{32}$")]
Severity = Literal["low", "medium", "high"]
AllowKind = Literal["hash", "path"]


class GuardPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    scheduled: bool
    quarantine: list[Severity] = Field(max_length=3)
    retention_days: int = Field(ge=1, le=365)
    on_upload: bool = False


class GuardDetection(BaseModel):
    rule: str
    severity: Severity


class GuardFinding(BaseModel):
    id: GuardId
    account: str
    path: str
    uid: int
    gid: int
    mode: str
    size: int
    sha256: str
    detections: list[GuardDetection]
    severity: Severity
    detected_at: int
    status: Literal[
        "detected", "quarantined", "restored", "deleted", "conflict", "recovered"
    ]
    recovery_available: bool = False
    recovered_path: str | None = None


class GuardAllowEntry(BaseModel):
    id: GuardId
    kind: AllowKind
    value: str


class GuardPage(BaseModel):
    items: list[GuardFinding]
    next_before: GuardId | None
    allow_list: list[GuardAllowEntry]


class GuardScanJob(BaseModel):
    id: str
    status: Literal["queued", "running", "ok", "failed"]
    result: dict[str, JsonValue] | None
    error: str | None
    created_at: datetime
    finished_at: datetime | None

    @classmethod
    def from_job(cls, job: Job, *, checkpoint: bool = False) -> "GuardScanJob":
        return cls.model_validate(
            {
                "id": str(job.id),
                "status": job.status,
                "result": job.result if checkpoint or job.status != "running" else None,
                "error": job.error,
                "created_at": job.created_at.replace(tzinfo=UTC),
                "finished_at": job.finished_at.replace(tzinfo=UTC)
                if job.finished_at
                else None,
            }
        )


class ScanBatch(BaseModel):
    complete: bool
    scanned: int = Field(ge=0)
    skipped: int = Field(ge=0)
    busy: int = Field(default=0, ge=0)
    errors: int = Field(ge=0)
    clamav: Literal["unknown", "unavailable", "active", "failed"]
    first_unrecorded_path: str | None = None
    last_path: str | None = Field(default=None, max_length=16384)


class UploadPending(BaseModel):
    user: str | None
    incarnation: GuardId | None


class UploadAlert(BaseModel):
    user: str
    account_id: int = Field(gt=0)
    incarnation: GuardId
    id: GuardId


class UploadAlertResult(BaseModel):
    alert: UploadAlert | None


class QuarantineAudit(BaseModel):
    id: GuardId
    user: str
    account_id: int = Field(gt=0)
    path: str
    severity: Severity


class QuarantineAuditResult(BaseModel):
    event: QuarantineAudit | None


class ScanRateLimited(Exception):
    pass


def policy(db: Session) -> GuardPolicy:
    setting = db.get(Setting, SETTING)
    upload = db.get(Setting, UPLOAD_SETTING)
    value = (
        GuardPolicy.model_validate(setting.value)
        if setting is not None
        else GuardPolicy(scheduled=True, quarantine=["high"], retention_days=30)
    )
    if upload is not None:
        value = GuardPolicy.model_validate(
            {**value.model_dump(), "on_upload": upload.value}
        )
    return value


def save_policy(db: Session, value: GuardPolicy, user_id: int, ip: str) -> GuardPolicy:
    db.rollback()
    with write_transaction(db):
        # Previous releases strictly decode the original policy setting.
        db.merge(
            Setting(
                key=SETTING, value=value.model_dump(mode="json", exclude={"on_upload"})
            )
        )
        db.merge(Setting(key=UPLOAD_SETTING, value=value.on_upload))
        audit(
            db,
            "guard.policy",
            SETTING,
            user_id=user_id,
            ip=ip,
            details=value.model_dump(),
        )
    return value


def accounts(db: Session, owner_id: int | None, after: int) -> list[Account]:
    query = select(Account).where(
        Account.deletion_pending.is_(False), Account.id > after
    )
    if owner_id is not None:
        query = query.where(Account.owner_user_id == owner_id)
    return list(db.scalars(query.order_by(Account.id).limit(101)))


def account(
    db: Session, account_id: int, owner_id: int | None = None
) -> Account | None:
    query = select(Account).where(
        Account.id == account_id, Account.deletion_pending.is_(False)
    )
    if owner_id is not None:
        query = query.where(Account.owner_user_id == owner_id)
    return db.scalar(query.execution_options(populate_existing=True))


def latest_scan(db: Session, account_id: int) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.account_id == account_id, Job.kind == SCAN)
        .order_by(Job.id.desc())
        .limit(1)
    )


def request_scan(
    db: Session, account_id: int, user_id: int, ip: str, *, client: bool
) -> GuardScanJob | None:
    db.rollback()
    with write_transaction(db):
        target = account(db, account_id, user_id if client else None)
        if target is None:
            return None
        previous = latest_scan(db, account_id)
        if previous is not None:
            if previous.status in PENDING:
                return GuardScanJob.from_job(previous)
            if client and previous.created_at > datetime.now(UTC).replace(
                tzinfo=None
            ) - timedelta(hours=1):
                raise ScanRateLimited
        job = enqueue(
            db,
            SCAN,
            {"scan_id": uuid4().hex},
            account_id=account_id,
            user_id=user_id,
            ip=ip,
            audit_details={"operation": SCAN},
        )
        db.refresh(job)
        return GuardScanJob.from_job(job)


async def findings(
    agent: AgentClient,
    account_id: int,
    username: str,
    before: str | None,
    *,
    incarnation: str | None = None,
    quarantined: bool = False,
) -> GuardPage:
    params: dict[str, JsonValue] = {
        "user": username,
        "account_id": account_id,
        "before": before,
    }
    if incarnation is not None:
        params["incarnation"] = incarnation
    if quarantined:
        params["quarantined"] = True
    result = await agent.call("guard.list", params)
    try:
        page = GuardPage.model_validate(result)
    except ValidationError:
        raise AgentProtocolError("Guard returned an invalid findings page.") from None
    if any(item.account != username for item in page.items):
        raise AgentProtocolError("Guard returned a different account.")
    return page


def _record_alerts(
    engine: Engine,
    account_id: int,
    username: str,
    admin_email: str,
    items: list[GuardFinding],
    *,
    busy_timeout_ms: int | None,
) -> bool:
    with Session(engine) as db, write_transaction(db, busy_timeout_ms=busy_timeout_ms):
        target = account(db, account_id)
        if target is None or target.username != username:
            return False
        owner = db.get(User, target.owner_user_id)
        recipients = {
            address
            for address in (admin_email, owner.email if owner else None)
            if address
        }
        known = set(
            db.scalars(
                select(GuardAlert.finding_id).where(
                    GuardAlert.finding_id.in_([item.id for item in items])
                )
            )
        )
        new = [item for item in items if item.id not in known]
        for item in new:
            db.add(GuardAlert(finding_id=item.id, account_id=account_id))
            audit(
                db,
                "guard.detect",
                f"guard:{item.id}",
                details={
                    "account_id": account_id,
                    "account": username,
                    "path": item.path,
                    "severity": item.severity,
                    "status": item.status,
                    "rules": list(dict.fromkeys(d.rule[:160] for d in item.detections))[
                        :16
                    ],
                },
            )
        if new:
            for recipient in sorted(recipients):
                db.add(
                    OutboxEmail(
                        to=recipient,
                        template="guard_findings",
                        context={
                            "account": username,
                            "findings": [
                                {
                                    "path": item.path,
                                    "severity": item.severity,
                                    "status": item.status,
                                }
                                for item in new
                            ],
                        },
                    )
                )
        return True


async def _deliver_alerts(
    engine: Engine,
    agent: AgentClient,
    account_id: int,
    username: str,
    admin_email: str,
    *,
    incarnation: str | None = None,
) -> bool:
    before = None
    while True:
        page = await findings(
            agent, account_id, username, before, incarnation=incarnation
        )
        if not await run_db_operation(
            _record_alerts,
            engine,
            account_id,
            username,
            admin_email,
            page.items,
            busy_timeout_ms=250 if incarnation is not None else None,
        ):
            return False
        if page.next_before is None:
            return True
        if before is not None and page.next_before >= before:
            raise AgentProtocolError("Guard pagination did not advance.")
        before = page.next_before


def _record_quarantine(engine: Engine, event: QuarantineAudit) -> None:
    # The account and finding can both be gone by the time the event arrives.
    with Session(engine) as db, write_transaction(db):
        target = f"guard:{event.id}"
        if (
            db.scalar(
                select(AuditLog.id)
                .where(AuditLog.action == AUTO_QUARANTINE, AuditLog.target == target)
                .limit(1)
            )
            is None
        ):
            audit(
                db,
                AUTO_QUARANTINE,
                target,
                details={
                    "account_id": event.account_id,
                    "account": event.user,
                    "path": event.path,
                    "severity": event.severity,
                    "status": "quarantined",
                },
            )


async def _deliver_quarantine_audit(engine: Engine, agent: AgentClient) -> bool:
    result = QuarantineAuditResult.model_validate(await agent.call("guard.audit", {}))
    if result.event is None:
        return False
    await run_db_operation(_record_quarantine, engine, result.event)
    await agent.call("guard.audit", {"ack": result.event.id, "user": result.event.user})
    return True


def _upload_target(engine: Engine, username: str) -> int | None:
    with Session(engine) as db:
        return db.scalar(
            select(Account.id).where(
                Account.username == username, Account.deletion_pending.is_(False)
            )
        )


def _upload_policy(engine: Engine) -> GuardPolicy:
    with Session(engine) as db:
        return policy(db)


async def _upload_turn(engine: Engine, agent: AgentClient, value: GuardPolicy) -> float:
    try:
        pending = UploadPending.model_validate(
            await agent.call("guard.upload_pending", {"enabled": True})
        )
        if pending.user is None:
            return 1.0
        if pending.incarnation is None:
            raise AgentProtocolError("Guard omitted the upload home incarnation.")
        username = pending.user
        # Read the SQL ID after the agent identifies the home. The agent must
        # still see that incarnation under its lifecycle lock before scanning.
        account_id = await run_db_operation(_upload_target, engine, username)
        if account_id is None:
            return 0.1
        await agent.call(
            "guard.upload_scan",
            {
                "user": username,
                "account_id": account_id,
                "incarnation": pending.incarnation,
                "quarantine": list(value.quarantine),
            },
        )
    except (AgentConflictError, AgentNotFoundError):
        # The agent keeps its work until a later turn can acquire the account.
        pass
    return 0.1


async def run_quarantine_audits(
    engine: Engine, agent: AgentClient, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        delay = 1.0
        try:
            if await _deliver_quarantine_audit(engine, agent):
                delay = 0.1
        except AgentConflictError:
            # A retry can acknowledge the audit after the account operation ends.
            pass
        except (AgentError, SQLAlchemyError, ValidationError):
            logger.warning("Guard quarantine audit delivery failed", exc_info=True)
        try:
            await asyncio.wait_for(stop.wait(), delay)
        except TimeoutError:
            continue


async def run_uploads(engine: Engine, agent: AgentClient, stop: asyncio.Event) -> None:
    enabled = False
    while not stop.is_set():
        delay = 1.0
        try:
            value = await run_db_operation(_upload_policy, engine)
            if value.on_upload:
                enabled = True
                delay = await _upload_turn(engine, agent, value)
            elif enabled:
                await agent.call("guard.upload_pending", {"enabled": False})
                enabled = False
        except (AgentError, SQLAlchemyError, ValidationError):
            logger.warning("Guard upload scanning failed", exc_info=True)
            delay = 5.0
        try:
            await asyncio.wait_for(stop.wait(), delay)
        except TimeoutError:
            continue


async def _upload_alert_turn(
    engine: Engine, agent: AgentClient, admin_email: str
) -> bool:
    async with asyncio.timeout(UPLOAD_ALERT_TIMEOUT):
        pending = UploadAlertResult.model_validate(
            await agent.call("guard.upload_alert_pending", {})
        )
        alert = pending.alert
        if alert is None:
            return False
        if await _deliver_alerts(
            engine,
            agent,
            alert.account_id,
            alert.user,
            admin_email,
            incarnation=alert.incarnation,
        ):
            await agent.call(
                "guard.upload_scan",
                {
                    "user": alert.user,
                    "account_id": alert.account_id,
                    "incarnation": alert.incarnation,
                    "quarantine": [],
                    "ack": alert.id,
                },
            )
        return True


async def run_upload_alerts(
    engine: Engine, agent: AgentClient, admin_email: str, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        delay = 1.0
        try:
            value = await run_db_operation(_upload_policy, engine)
            if value.on_upload and await _upload_alert_turn(engine, agent, admin_email):
                delay = 0.1
        except (AgentConflictError, AgentNotFoundError, TimeoutError):
            # The agent rotates to the next account before retrying this receipt.
            pass
        except (AgentError, SQLAlchemyError, ValidationError):
            logger.warning("Guard upload alert delivery failed", exc_info=True)
        try:
            await asyncio.wait_for(stop.wait(), delay)
        except TimeoutError:
            continue


def _scan_target(engine: Engine, account_id: int) -> tuple[str, GuardPolicy] | None:
    with Session(engine) as db:
        target = account(db, account_id)
        return (target.username, policy(db)) if target is not None else None


def _store_progress(engine: Engine, job: Job, progress: dict[str, object]) -> None:
    with Session(engine) as db, write_transaction(db):
        db.execute(
            update(Job)
            .where(
                Job.id == job.id,
                Job.account_id == job.account_id,
                Job.status == "running",
            )
            .values(result=progress)
        )


async def run_scan(
    engine: Engine,
    agent: AgentClient,
    admin_email: str,
    job: Job,
    *,
    start: bool = True,
) -> JobOutcome:
    if job.account_id is None:
        return JobOutcome(error="Guard account was removed.")
    target = await run_db_operation(_scan_target, engine, job.account_id)
    if target is None:
        return JobOutcome(error="Guard account is unavailable.")
    username, _ = target
    scan_id = job.params.get("scan_id")
    if not isinstance(scan_id, str):
        scan_id = uuid5(
            NAMESPACE_OID, f"lpanel.guard:{job.id}:{job.created_at.isoformat()}"
        ).hex
    clock = asyncio.get_running_loop().time
    deadline = clock() + SCAN_SLICE_SECONDS
    next_progress = 0.0
    observed = clock()
    previous_scanned = 0
    batch = ScanBatch(complete=False, scanned=0, skipped=0, errors=0, clamav="unknown")
    failure = None
    try:
        while True:
            current = await run_db_operation(_scan_target, engine, job.account_id)
            if current is None or current[0] != username:
                return JobOutcome(error="Guard account changed during the scan.")
            batch = ScanBatch.model_validate(
                await agent.call(
                    SCAN,
                    {
                        "user": username,
                        "account_id": job.account_id,
                        "scan_id": scan_id,
                        "start": start,
                        "quarantine": list(current[1].quarantine),
                    },
                )
            )
            start = False
            if clock() >= next_progress or batch.complete:
                now = clock()
                progress = batch.model_dump(
                    exclude={"complete", "first_unrecorded_path"}
                )
                # A resumed scan's first checkpoint may include files from an earlier slice.
                progress["files_per_second"] = (
                    round(
                        max(0, batch.scanned - previous_scanned) / (now - observed), 1
                    )
                    if next_progress and now > observed
                    else None
                )
                progress["observed_at"] = datetime.now(UTC).isoformat()
                try:
                    await run_db_operation(_store_progress, engine, job, progress)
                except SQLAlchemyError:
                    logger.debug("Could not publish Guard scan progress", exc_info=True)
                previous_scanned, observed = batch.scanned, now
                next_progress = now + 2.0
            if batch.complete or clock() >= deadline:
                break
    except (AgentError, ValidationError):
        failure = "The agent did not complete the Guard scan."
    totals = batch.model_dump(
        exclude={"complete", "first_unrecorded_path", "last_path"}
    )
    if (
        failure
        and job.result
        and isinstance(previous := job.result.get("scanned"), int)
        and previous > batch.scanned
    ):
        totals = {key: job.result[key] for key in totals if key in job.result}

    if failure is None and batch.complete:
        issues = []
        if batch.first_unrecorded_path is not None:
            issues.append(
                f"Guard could not record all findings. First path is {batch.first_unrecorded_path}."
            )
        elif batch.errors:
            issues.append("Guard finished with scan or quarantine errors.")
        if batch.clamav == "failed":
            issues.append("ClamAV did not return a verdict for all scanned files.")
        failure = " ".join(issues) or None
    # List durable records even after an interrupted batch. Queue account-scoped
    # alerts and their deduplication markers in the same transaction.
    try:
        if not await _deliver_alerts(
            engine, agent, job.account_id, username, admin_email
        ):
            return JobOutcome(
                error="Guard account changed before alerts could be queued."
            )
    except AgentError:
        if batch.complete or failure is not None:
            failure = failure or "Guard could not read findings for alerts."
        else:
            logger.warning("Guard will retry reading findings on the next scan slice")
    return JobOutcome(
        result=totals, error=failure, reconcile=failure is None and not batch.complete
    )


async def resume_scan(
    engine: Engine, agent: AgentClient, admin_email: str, job: Job
) -> JobOutcome | None:
    outcome = await run_scan(engine, agent, admin_email, job, start=False)
    return None if outcome.reconcile else outcome


def queue_scheduled(engine: Engine) -> GuardPolicy:
    with Session(engine) as db, write_transaction(db):
        value = policy(db)
        if not value.scheduled:
            return value
        capacity = SCHEDULE_QUEUE_SIZE - (
            db.scalar(
                select(func.count())
                .select_from(Job)
                .where(Job.kind == SCAN, Job.status.in_(PENDING))
            )
            or 0
        )
        if capacity <= 0:
            return value
        now = datetime.now(UTC).replace(tzinfo=None)
        recent = (
            select(Job.id)
            .where(
                Job.kind == SCAN,
                Job.account_id == Account.id,
                Job.status.in_(PENDING)
                | and_(Job.status == "ok", Job.finished_at >= now - timedelta(days=1))
                | and_(
                    Job.status == "failed", Job.finished_at >= now - timedelta(hours=1)
                ),
            )
            .exists()
        )
        last_attempt = (
            select(func.max(Job.created_at))
            .where(Job.kind == SCAN, Job.account_id == Account.id)
            .scalar_subquery()
        )
        due = db.scalars(
            select(Account.id)
            .where(Account.deletion_pending.is_(False), ~recent)
            .order_by(last_attempt, Account.id)
            .limit(capacity)
        ).all()
        for account_id in due:
            enqueue(
                db,
                SCAN,
                {"scan_id": uuid4().hex},
                account_id=account_id,
                audit_details={"operation": SCAN, "scheduled": True},
            )
        return value


async def run_schedule(engine: Engine, agent: AgentClient, stop: asyncio.Event) -> None:
    next_prune = 0.0
    clock = asyncio.get_running_loop().time
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), POLL_SECONDS)
            return
        except TimeoutError:
            pass
        try:
            value = await run_db_operation(queue_scheduled, engine)
            if clock() >= next_prune:
                result = await agent.call(
                    "guard.prune", {"retention_days": value.retention_days}
                )
                if isinstance(result, dict) and result.get("complete") is True:
                    next_prune = clock() + 3600
        except (AgentError, SQLAlchemyError, ValidationError):
            logger.warning("Guard scheduling or retention failed", exc_info=True)
