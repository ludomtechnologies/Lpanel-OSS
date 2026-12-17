from datetime import UTC, datetime, timedelta

from pydantic import BaseModel
from sqlalchemy import String, and_, case, cast, distinct, func, literal, select
from sqlalchemy.orm import Session

from lpanel.models import Account, AuditLog, Job
from lpanel.services.guard import AUTO_QUARANTINE, SCAN, GuardScanJob

DETECT = "guard.detect"
EVENTS = (
    DETECT,
    AUTO_QUARANTINE,
    "guard.quarantine",
    "guard.restore",
    "guard.recover",
    "guard.delete",
)
ACTIVITY_LIMIT = 24
HISTORY_DAYS = 7


class ActiveScan(BaseModel):
    account: str | None
    account_id: str | None
    job: GuardScanJob
    findings: int | None


class GuardActivity(BaseModel):
    id: str
    action: str
    account: str | None
    path: str | None
    at: datetime


class GuardCount(BaseModel):
    label: str
    count: int


class GuardDay(BaseModel):
    at: int
    count: int


class GuardDashboard(BaseModel):
    last_scan: GuardScanJob | None
    last_scan_account: str | None
    active: list[ActiveScan]
    queued: int
    files_24h: int
    files_7d: int
    threats: int
    quarantined: int
    restored: int
    days: list[GuardDay]
    accounts: list[GuardCount]
    rules: list[GuardCount]
    activity: list[GuardActivity]


def dashboard(db: Session, now: datetime) -> GuardDashboard:
    since = now - timedelta(days=HISTORY_DAYS)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    account_id = func.json_extract(AuditLog.details, "$.account_id")
    path = func.json_extract(AuditLog.details, "$.path")
    # Old audit rows only carry an ID, which SQLite may reuse after deletion.
    historical_account = and_(
        Account.id == account_id, Account.created_at < AuditLog.created_at
    )
    recorded_username = func.coalesce(
        func.json_extract(AuditLog.details, "$.account"), Account.username
    )
    by_account = select(Job, Account.username).outerjoin(
        Account, Job.account_id == Account.id
    )
    last = db.execute(
        by_account.where(Job.kind == SCAN, Job.finished_at.is_not(None))
        .order_by(Job.finished_at.desc(), Job.id.desc())
        .limit(1)
    ).first()
    active: list[ActiveScan] = []
    activity = []
    job_target = literal("job:") + cast(Job.id, String)
    started_at = (
        select(AuditLog.created_at)
        .where(AuditLog.action == "job.start", AuditLog.target == job_target)
        .order_by(AuditLog.id.desc())
        .limit(1)
        .correlate(Job)
        .scalar_subquery()
    )
    for job, username, started in db.execute(
        by_account.add_columns(started_at)
        .where(
            Job.kind == SCAN,
            Job.status != "queued",
            (Job.status == "running") | (Job.finished_at >= since),
        )
        .order_by(func.coalesce(Job.finished_at, now).desc(), Job.id.desc())
        .limit(ACTIVITY_LIMIT)
    ):
        if started:
            activity.append(
                GuardActivity(
                    id=f"start-{job.id}",
                    action="scan.started",
                    account=username,
                    path=None,
                    at=started.replace(tzinfo=UTC),
                )
            )
        if job.finished_at:
            activity.append(
                GuardActivity(
                    id=f"finish-{job.id}",
                    action="scan.finished" if job.status == "ok" else "scan.failed",
                    account=username,
                    path=None,
                    at=job.finished_at.replace(tzinfo=UTC),
                )
            )
        if job.status == "running" and len(active) < 8:
            findings = (
                db.scalar(
                    select(func.count()).where(
                        AuditLog.action == DETECT,
                        AuditLog.created_at >= started,
                        account_id == job.account_id,
                    )
                )
                if started and job.account_id is not None
                else None
            )
            active.append(
                ActiveScan(
                    account=username,
                    account_id=str(job.account_id) if job.account_id else None,
                    job=GuardScanJob.from_job(job, checkpoint=True),
                    findings=findings,
                )
            )

    for row_id, action, username, display_path, at in db.execute(
        select(
            AuditLog.id, AuditLog.action, recorded_username, path, AuditLog.created_at
        )
        .outerjoin(Account, historical_account)
        .where(AuditLog.action.in_(EVENTS), AuditLog.created_at >= since)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(ACTIVITY_LIMIT)
    ):
        activity.append(
            GuardActivity(
                id=f"audit-{row_id}",
                action=action,
                account=username,
                path=display_path,
                at=at.replace(tzinfo=UTC),
            )
        )
    activity.sort(key=lambda event: event.at, reverse=True)

    scanned = func.json_extract(Job.result, "$.scanned")
    files_24h, files_7d = (
        db.execute(
            select(
                func.coalesce(
                    func.sum(
                        case(
                            (Job.finished_at >= now - timedelta(days=1), scanned),
                            else_=0,
                        )
                    ),
                    0,
                ),
                func.coalesce(func.sum(scanned), 0),
            ).where(Job.kind == SCAN, Job.finished_at >= since)
        )
        .one()
        ._t
    )
    counts = select(func.count(distinct(AuditLog.target))).where(
        AuditLog.created_at >= since
    )
    threats = db.scalar(counts.where(AuditLog.action == DETECT)) or 0
    quarantined = (
        db.scalar(
            counts.where(AuditLog.action.in_((AUTO_QUARANTINE, "guard.quarantine")))
        )
        or 0
    )
    restored = (
        db.scalar(counts.where(AuditLog.action.in_(("guard.restore", "guard.recover"))))
        or 0
    )
    queued = (
        db.scalar(select(func.count()).where(Job.kind == SCAN, Job.status == "queued"))
        or 0
    )

    day = func.date(AuditLog.created_at)
    period_start = today - timedelta(days=HISTORY_DAYS - 1)
    history = dict(
        db.execute(
            select(day, func.count())
            .where(AuditLog.action == DETECT, AuditLog.created_at >= period_start)
            .group_by(day)
        )
        .tuples()
        .all()
    )
    days = [period_start + timedelta(days=offset) for offset in range(HISTORY_DAYS)]
    affected = func.count().label("total")
    accounts = [
        GuardCount(label=username or f"Account #{account_key}", count=count)
        for account_key, username, count in db.execute(
            select(account_id, recorded_username, affected)
            .outerjoin(Account, historical_account)
            .where(
                AuditLog.action == DETECT,
                AuditLog.created_at >= since,
                account_id.is_not(None),
            )
            .group_by(account_id, recorded_username)
            .order_by(affected.desc(), account_id)
            .limit(6)
        )
    ]
    rule = func.json_each(AuditLog.details, "$.rules").table_valued(
        "value", joins_implicitly=True
    )
    rules = [
        GuardCount(label=name, count=count)
        for name, count in db.execute(
            select(rule.c.value, affected)
            .select_from(AuditLog, rule)
            .where(
                AuditLog.action == DETECT,
                AuditLog.created_at >= since,
                func.typeof(rule.c.value) == "text",
            )
            .group_by(rule.c.value)
            .order_by(affected.desc(), rule.c.value)
            .limit(8)
        )
    ]
    return GuardDashboard(
        last_scan=GuardScanJob.from_job(last[0]) if last else None,
        last_scan_account=last[1] if last else None,
        active=active,
        queued=queued,
        files_24h=files_24h,
        files_7d=files_7d,
        threats=threats,
        quarantined=quarantined,
        restored=restored,
        days=[
            GuardDay(
                at=int(value.replace(tzinfo=UTC).timestamp()),
                count=history.get(value.date().isoformat(), 0),
            )
            for value in days
        ],
        accounts=accounts,
        rules=rules,
        activity=activity[:ACTIVITY_LIMIT],
    )
