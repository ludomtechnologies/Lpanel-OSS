import asyncio
import fcntl
import json
import logging
import os
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from contextvars import copy_context
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from sqlalchemy import Engine, case, func, literal, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql.elements import ColumnElement

from lpanel.db import write_transaction
from lpanel.models import Account, Job
from lpanel.services import notifications
from lpanel.services.audit import audit

JobResult = dict[str, object] | None


@dataclass(frozen=True)
class JobOutcome:
    result: JobResult = None
    error: str | None = None
    # Apply related DB changes in the job's completion transaction. Return
    # false without writing if the original target no longer exists.
    persist: Callable[[Session], bool] | None = None
    reconcile: bool = False


JobHandler = Callable[[Job], Awaitable[JobResult | JobOutcome]]
RecoveryHandler = Callable[[Job], Awaitable[JobOutcome | None]]
POLL_INTERVAL = 1.0
logger = logging.getLogger(__name__)


def enqueue(
    db: Session,
    kind: str,
    params: dict[str, object],
    *,
    account_id: int | None = None,
    user_id: int | None = None,
    ip: str | None = None,
    audit_details: dict[str, object] | None = None,
) -> Job:
    """Queue a job and its audit entry in the caller's transaction."""
    job = Job(kind=kind, params=params, account_id=account_id)
    db.add(job)
    db.flush()
    audit(
        db,
        "job.enqueue",
        f"job:{job.id}",
        user_id=user_id,
        ip=ip,
        details=audit_details,
    )
    return job


def find_job(
    db: Session, job_id: int, *, owner_user_id: int | None = None
) -> Job | None:
    query = select(Job).where(Job.id == job_id)
    if owner_user_id is not None:
        query = query.join(Account, Account.id == Job.account_id).where(
            Account.owner_user_id == owner_user_id
        )
    return db.scalar(query)


def recover_interrupted_jobs(engine: Engine, recoverable: tuple[str, ...]) -> list[Job]:
    # A job may have changed the host before the previous process exited.
    with Session(engine, expire_on_commit=False) as db, db.begin():
        ids = db.scalars(
            update(Job)
            .where(Job.status == "running", Job.kind.not_in(recoverable))
            .values(
                status="failed",
                result=None,
                error="Job interrupted by an API restart.",
                finished_at=datetime.now(UTC).replace(tzinfo=None),
            )
            .returning(Job.id)
        ).all()
        for job_id in ids:
            audit(db, "job.interrupted", f"job:{job_id}")
        # SQLite can contain malformed JSON after storage or manual repair
        # errors. Quarantine it before ORM decoding can abort the whole batch.
        db.execute(
            update(Job)
            .where(Job.status == "running", func.json_valid(Job.params) != 1)
            .values(params={})
        )
        return list(
            db.scalars(
                select(Job)
                .where(Job.status == "running", Job.kind.in_(recoverable))
                .order_by(Job.id)
            )
        )


_BACKUP_DEPENDENT_KINDS = ("appinstall.run", "site.copy")


def _runnable_job(
    backup_dependent_kinds: tuple[str, ...] = _BACKUP_DEPENDENT_KINDS,
) -> ColumnElement[bool]:
    params = case((func.json_valid(Job.params) == 1, Job.params), else_=literal("{}"))
    managed_backup = (Job.kind == "account.backup") & func.coalesce(
        func.json_extract(params, "$.site_copy_managed"), 0
    ).is_(True)
    runnable = (Job.status == "queued") & ~managed_backup
    if not backup_dependent_kinds:
        return runnable

    backup = aliased(Job)
    backup_params = case(
        (func.json_valid(backup.params) == 1, backup.params), else_=literal("{}")
    )
    waiting_for_backup = (
        select(backup.id)
        .where(
            Job.kind.in_(backup_dependent_kinds),
            backup.id
            == func.coalesce(
                func.json_extract(params, "$.backup_job_id"),
                func.json_extract(params, "$.wordpress_backup_job_id"),
            ),
            backup.account_id == Job.account_id,
            backup.kind == "account.backup",
            ~func.coalesce(
                func.json_extract(backup_params, "$.site_copy_managed"), 0
            ).is_(True),
            backup.status.in_(("queued", "running")),
        )
        .exists()
    )
    return runnable & ~waiting_for_backup


def _runnable_lanes(
    engine: Engine, dedicated_kinds: tuple[str, ...]
) -> set[str | None]:
    lane = case((Job.kind.in_(dedicated_kinds), Job.kind), else_=None)
    with Session(engine) as db:
        return set(db.scalars(select(lane).where(_runnable_job()).distinct()))


def claim_next_job(
    engine: Engine,
    *,
    include_kind: str | None = None,
    exclude_kinds: tuple[str, ...] = (),
) -> Job | None:
    backup_dependent_kinds = tuple(
        kind
        for kind in _BACKUP_DEPENDENT_KINDS
        if include_kind in (None, kind) and kind not in exclude_kinds
    )
    queued = select(Job.id).where(_runnable_job(backup_dependent_kinds))
    if include_kind is not None:
        queued = queued.where(Job.kind == include_kind)
    if exclude_kinds:
        queued = queued.where(Job.kind.not_in(exclude_kinds))
    # Only queues that can claim a copy job need to inspect its backup dependency.
    backup_dependent_kinds = tuple(
        kind
        for kind in ("appinstall.run", "site.copy")
        if include_kind in (None, kind) and kind not in exclude_kinds
    )
    if backup_dependent_kinds:
        backup = aliased(Job)
        params = case(
            (func.json_valid(Job.params) == 1, Job.params), else_=literal("{}")
        )
        waiting_for_backup = (
            select(backup.id)
            .where(
                Job.kind.in_(backup_dependent_kinds),
                backup.id
                == func.coalesce(
                    func.json_extract(params, "$.backup_job_id"),
                    func.json_extract(params, "$.wordpress_backup_job_id"),
                ),
                backup.account_id == Job.account_id,
                backup.kind == "account.backup",
                ~func.coalesce(
                    func.json_extract(
                        case(
                            (func.json_valid(backup.params) == 1, backup.params),
                            else_=literal("{}"),
                        ),
                        "$.site_copy_managed",
                    ),
                    0,
                ).is_(True),
                backup.status.in_(("queued", "running")),
            )
            .exists()
        )
        queued = queued.where(~waiting_for_backup)
    next_id = queued.order_by(Job.id).limit(1)
    # The independent workers frequently poll empty lanes. Avoid competing
    # for SQLite's writer lock unless this lane has something to claim.
    with Session(engine) as db:
        if db.scalar(next_id) is None:
            return None
    with Session(engine, expire_on_commit=False) as db, db.begin():
        job = db.scalar(
            update(Job)
            .where(Job.id == next_id.scalar_subquery(), Job.status == "queued")
            .values(
                status="running",
                params=case(
                    (func.json_valid(Job.params) == 1, Job.params), else_=literal("{}")
                ),
            )
            .returning(Job)
        )
        if job is not None:
            audit(db, "job.start", f"job:{job.id}")
        return job


def save_progress(engine: Engine, job_id: int, result: dict[str, object]) -> None:
    with Session(engine) as db, write_transaction(db):
        job = db.get(Job, job_id)
        if job is not None and job.status == "running":
            job.result = result


def finish_job(engine: Engine, job_id: int, outcome: JobOutcome) -> None:
    with Session(engine) as db, write_transaction(db):
        job = db.get(Job, job_id)
        if job is None or job.status != "running":
            return
        if outcome.persist is not None and not outcome.persist(db):
            outcome = JobOutcome(error="Job target changed before completion.")
        job.status = "ok" if outcome.error is None else "failed"
        job.result = outcome.result
        job.error = outcome.error
        job.finished_at = datetime.now(UTC).replace(tzinfo=None)
        audit(db, f"job.{job.status}", f"job:{job_id}")
        if (
            job.status == "failed"
            and job.kind == "account.backup"
            and job.params.get("action") == "create"
            and job.account_id is not None
        ):
            account = db.get(Account, job.account_id)
            if account is not None:
                notifications.publish(
                    db,
                    notifications.EventKind.BACKUP_FAILED,
                    f"account:{account.id}",
                    f"job:{job.id}",
                    f"Could not create the backup for {account.username}.",
                    account=account,
                )


def record_recovery_error(engine: Engine, job_id: int, error: str) -> None:
    with Session(engine) as db, db.begin():
        db.execute(
            update(Job)
            .where(Job.id == job_id, Job.status == "running")
            .values(error=error)
        )


async def execute_job(job: Job, handlers: Mapping[str, JobHandler]) -> JobOutcome:
    handler = handlers.get(job.kind)
    if handler is None:
        return JobOutcome(error="Unsupported job kind.")

    async def run_handler() -> JobResult | JobOutcome:
        return await handler(job)

    handler_task = asyncio.create_task(run_handler())
    try:
        # Waiting for completion separately keeps worker cancellation distinct
        # from cancellation reported by the handler task.
        await asyncio.wait([handler_task])
    except asyncio.CancelledError:
        handler_task.cancel()
        await asyncio.gather(handler_task, return_exceptions=True)
        raise

    try:
        # Handlers return only data safe to expose to the job's account owner.
        result = handler_task.result()
        outcome = result if isinstance(result, JobOutcome) else JobOutcome(result)
        json.dumps(outcome.result, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except (asyncio.CancelledError, Exception) as exc:  # noqa: BLE001
        logger.warning("Job %s failed (%s)", job.id, type(exc).__name__)
        return JobOutcome(error="Job execution failed.")
    return outcome


async def run_worker(
    engine: Engine,
    database_path: Path,
    handlers: Mapping[str, JobHandler],
    stop: asyncio.Event,
    *,
    recovery_handlers: Mapping[str, RecoveryHandler] | None = None,
    dedicated_workers: Mapping[str, int] | None = None,
) -> None:
    database_path = database_path.resolve()
    lock_path = database_path.with_name(f"{database_path.name}.jobs")
    while not stop.is_set():
        try:
            lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            logger.error("Job worker could not open the lock (%s)", type(exc).__name__)
        else:
            try:
                # Hold the lock across recovery and execution. Keep the file
                # in place so all API processes open and lock the same inode.
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            except OSError as exc:
                logger.error(
                    "Job worker could not acquire the lock (%s)", type(exc).__name__
                )
            else:
                await process_queue(
                    engine,
                    handlers,
                    stop,
                    recovery_handlers or {},
                    dedicated_workers or {},
                )
                return
            finally:
                os.close(lock_fd)
        await wait_for_poll(stop)


async def run_db_operation[T, **P](
    operation: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
) -> T:
    pending = asyncio.get_running_loop().run_in_executor(
        None, copy_context().run, partial(operation, *args, **kwargs)
    )
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        # The thread can still commit. Keep the worker lock until it settles
        # so the next worker recovers every interrupted claim.
        while not pending.done():
            try:
                await asyncio.wait([pending])
            except asyncio.CancelledError:
                continue
        if not pending.cancelled():
            pending.exception()
        raise


async def process_queue(
    engine: Engine,
    handlers: Mapping[str, JobHandler],
    stop: asyncio.Event,
    recovery_handlers: Mapping[str, RecoveryHandler],
    dedicated_workers: Mapping[str, int],
) -> None:
    while not stop.is_set():
        try:
            interrupted = await run_db_operation(
                recover_interrupted_jobs, engine, tuple(recovery_handlers)
            )
        except SQLAlchemyError as exc:
            logger.error("Job queue recovery failed (%s)", type(exc).__name__)
            await wait_for_poll(stop)
        else:
            break
    else:
        return

    if not dedicated_workers:
        await _process_jobs(
            engine,
            handlers,
            stop,
            partial(run_db_operation, claim_next_job, engine),
            recovery_handlers,
            deque(interrupted),
        )
        return

    poll_lock = asyncio.Lock()
    clock = asyncio.get_running_loop().time
    next_poll = 0.0
    runnable: set[str | None] = set()
    dedicated_kinds = tuple(dedicated_workers)

    async def claim(kind: str | None = None) -> Job | None:
        nonlocal next_poll, runnable
        async with poll_lock:
            if clock() >= next_poll:
                # Share the read-only poll across lanes so idle slots cannot
                # flood SQLite and the executor with identical queue reads.
                runnable = set()
                try:
                    runnable = await run_db_operation(
                        _runnable_lanes, engine, dedicated_kinds
                    )
                finally:
                    next_poll = clock() + POLL_INTERVAL
            if stop.is_set():
                return None
            if kind not in runnable:
                return None
            return await run_db_operation(
                claim_next_job,
                engine,
                include_kind=kind,
                exclude_kinds=dedicated_kinds if kind is None else (),
            )

    async with asyncio.TaskGroup() as workers:
        workers.create_task(
            _process_jobs(
                engine,
                handlers,
                stop,
                claim,
                recovery_handlers,
                deque(job for job in interrupted if job.kind not in dedicated_workers),
            )
        )
        for kind, count in dedicated_workers.items():
            claim_kind = partial(claim, kind)
            # Give each interrupted job to one worker, just like a newly claimed job.
            lane = [job for job in interrupted if job.kind == kind]
            for slot in range(count):
                workers.create_task(
                    _process_jobs(
                        engine,
                        handlers,
                        stop,
                        claim_kind,
                        recovery_handlers,
                        deque(lane[slot::count]),
                    )
                )


async def _process_jobs(
    engine: Engine,
    handlers: Mapping[str, JobHandler],
    stop: asyncio.Event,
    claim: Callable[[], Awaitable[Job | None]],
    recovery_handlers: Mapping[str, RecoveryHandler],
    pending: deque[Job],
) -> None:
    next_recovery = 0.0
    clock = asyncio.get_running_loop().time
    completed: tuple[int, JobOutcome] | None = None
    recovering: tuple[Job, str] | None = None
    while not stop.is_set() or completed is not None or recovering is not None:
        try:
            if completed is not None:
                # Retry storing the outcome after a database failure. The handler
                # has already run and may have applied changes outside SQLite.
                await run_db_operation(finish_job, engine, *completed)
                completed = None
                continue
            if recovering is not None:
                recovery_job, error = recovering
                await run_db_operation(
                    record_recovery_error, engine, recovery_job.id, error
                )
                recovery_job.error = error
                pending.append(recovery_job)
                recovering = None
                continue
            if pending and clock() >= next_recovery:
                interrupted = pending[0]
                try:
                    outcome = await recovery_handlers[interrupted.kind](interrupted)
                except SQLAlchemyError:
                    raise
                except Exception as exc:  # noqa: BLE001 - isolate a failing recovery handler
                    logger.warning(
                        "Job %s recovery failed (%s)",
                        interrupted.id,
                        type(exc).__name__,
                    )
                    outcome = JobOutcome(error="Could not recover the interrupted job.")
                if outcome is None:
                    pending.rotate(-1)
                    next_recovery = clock() + POLL_INTERVAL
                else:
                    pending.popleft()
                    completed = (interrupted.id, outcome)
                    continue
                if stop.is_set():
                    return
            job = await claim()
        except SQLAlchemyError as exc:
            logger.error("Job queue database operation failed (%s)", type(exc).__name__)
            if stop.is_set():
                # The lifespan bounds this grace period. Allow another write
                # without running a new handler after shutdown begins.
                await asyncio.sleep(POLL_INTERVAL)
                continue
        else:
            if job is not None:
                outcome = await execute_job(job, handlers)
                if outcome.reconcile and job.kind in recovery_handlers:
                    if outcome.error is None:
                        pending.append(job)
                    else:
                        recovering = (job, outcome.error)
                else:
                    completed = (job.id, outcome)
                continue
        await wait_for_poll(stop)


async def wait_for_poll(stop: asyncio.Event) -> None:
    try:
        await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL)
    except TimeoutError:
        pass
