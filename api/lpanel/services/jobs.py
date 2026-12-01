import asyncio
import fcntl
import json
import logging
import os
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from sqlalchemy import Engine, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.models import Account, Job
from lpanel.services.audit import audit

JobResult = dict[str, object] | None
JobHandler = Callable[[Job], Awaitable[JobResult]]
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
) -> Job:
    """Queue a job and its audit entry in the caller's transaction."""
    job = Job(kind=kind, params=params, account_id=account_id)
    db.add(job)
    db.flush()
    audit(db, "job.enqueue", f"job:{job.id}", user_id=user_id, ip=ip)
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


def fail_interrupted_jobs(engine: Engine) -> None:
    # A job may have changed the host before the previous process exited.
    with Session(engine) as db, db.begin():
        ids = db.scalars(
            update(Job)
            .where(Job.status == "running")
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


def claim_next_job(engine: Engine) -> Job | None:
    with Session(engine, expire_on_commit=False) as db, db.begin():
        next_id = select(Job.id).where(Job.status == "queued").order_by(Job.id).limit(1)
        job = db.scalar(
            update(Job)
            .where(Job.id == next_id.scalar_subquery(), Job.status == "queued")
            .values(status="running")
            .returning(Job)
        )
        if job is not None:
            audit(db, "job.start", f"job:{job.id}")
        return job


def finish_job(
    engine: Engine, job_id: int, result: JobResult, error: str | None
) -> None:
    status = "ok" if error is None else "failed"
    with Session(engine) as db, db.begin():
        finished_id = db.scalar(
            update(Job)
            .where(Job.id == job_id, Job.status == "running")
            .values(
                status=status,
                result=result,
                error=error,
                finished_at=datetime.now(UTC).replace(tzinfo=None),
            )
            .returning(Job.id)
        )
        if finished_id is not None:
            audit(db, f"job.{status}", f"job:{job_id}")


async def execute_job(
    job: Job, handlers: Mapping[str, JobHandler]
) -> tuple[JobResult, str | None]:
    handler = handlers.get(job.kind)
    if handler is None:
        return None, "Unsupported job kind."

    async def run_handler() -> JobResult:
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
        json.dumps(result, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except (asyncio.CancelledError, Exception) as exc:  # noqa: BLE001
        logger.warning("Job %s failed (%s)", job.id, type(exc).__name__)
        return None, "Job execution failed."
    return result, None


async def run_worker(
    engine: Engine,
    database_path: Path,
    handlers: Mapping[str, JobHandler],
    stop: asyncio.Event,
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
                await process_queue(engine, handlers, stop)
                return
            finally:
                os.close(lock_fd)
        await wait_for_poll(stop)


async def _run_db_operation[T, **P](
    operation: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs
) -> T:
    pending = asyncio.get_running_loop().run_in_executor(
        None, partial(operation, *args, **kwargs)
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
    engine: Engine, handlers: Mapping[str, JobHandler], stop: asyncio.Event
) -> None:
    recovered = False
    completed: tuple[int, JobResult, str | None] | None = None
    while not stop.is_set() or completed is not None:
        try:
            if not recovered:
                await _run_db_operation(fail_interrupted_jobs, engine)
                recovered = True
                continue
            if completed is not None:
                # Retry storing the outcome after a database failure. The handler
                # has already run and may have applied changes outside SQLite.
                await _run_db_operation(finish_job, engine, *completed)
                completed = None
                continue
            job = await _run_db_operation(claim_next_job, engine)
        except SQLAlchemyError as exc:
            logger.error("Job queue database operation failed (%s)", type(exc).__name__)
            if stop.is_set():
                return
        else:
            if job is not None:
                job_id = job.id
                result, error = await execute_job(job, handlers)
                completed = (job_id, result, error)
                continue
        await wait_for_poll(stop)


async def wait_for_poll(stop: asyncio.Event) -> None:
    try:
        await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL)
    except TimeoutError:
        pass
