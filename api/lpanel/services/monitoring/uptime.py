import asyncio
import logging
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from time import time
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import Engine, Select, and_, delete, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.db import write_transaction
from lpanel.models import Account, MonitorIncident, MonitorTarget, Site, UptimeMonth
from lpanel.services import notifications
from lpanel.services.monitoring import probes
from lpanel.services.monitoring.probes import Outcome, SiteResolver

log = logging.getLogger(__name__)
INTERVAL = 60
MAX_GAP = INTERVAL * 2 + 30
PARALLEL_SERVICE_PROBES = 16
# At 500 sites, even a synchronized backlog takes 11 waves (66 seconds).
# This leaves time for the 60-second cadence, idle scanning and database IO
# within MAX_GAP, without crediting longer periods without measurements.
PARALLEL_SITE_PROBES = 48
SITE_SCAN_INTERVAL = 5
PAGE_SIZE = 50
MONTHS_RETAINED = 13


class UptimeRow(BaseModel):
    key: str
    label: str
    status: Literal["up", "down", "unknown"]
    checked_at: int | None
    reason: str | None
    uptime_percent: float | None
    observed_seconds: int
    downtime_seconds: int


class UptimeReport(BaseModel):
    month: str
    sites: list[UptimeRow]
    services: list[UptimeRow]
    next_before_id: str | None


class IncidentView(BaseModel):
    started_at: int
    ended_at: int | None
    recovery_observed: bool | None
    reason: str


class IncidentPage(BaseModel):
    items: list[IncidentView]
    next_before: int | None


@dataclass(frozen=True)
class SiteProbe:
    id: int
    account_id: int
    owner_id: int
    created_at: datetime
    domain: str
    https: bool

    @classmethod
    def from_site(cls, site: Site, owner_id: int) -> "SiteProbe":
        return cls(
            site.id,
            site.account_id,
            owner_id,
            site.created_at,
            site.domain,
            site.ssl_enabled,
        )


@dataclass(frozen=True)
class SiteCheck:
    site: SiteProbe
    result: Outcome
    at: int


def month_at(at: int) -> str:
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m")


def _next_month(at: int) -> int:
    date = datetime.fromtimestamp(at, UTC)
    year, month = divmod(date.year * 12 + date.month, 12)
    return int(datetime(year, month + 1, 1, tzinfo=UTC).timestamp())


def month_cutoff(now: int) -> str:
    date = datetime.fromtimestamp(now, UTC)
    year, month = divmod(date.year * 12 + date.month - MONTHS_RETAINED, 12)
    return f"{year:04d}-{month + 1:02d}"


def eligible_sites() -> Select[tuple[Site]]:
    return (
        select(Site)
        .join(Account, Site.account_id == Account.id)
        .where(
            Account.deletion_pending.is_(False),
            Site.pending_operation.is_(None)
            | ~Site.pending_operation["action"].as_string().in_(("create", "delete")),
        )
    )


def _add_interval(
    db: Session,
    target: str,
    start: int,
    end: int,
    up: bool,
) -> None:
    while start < end:
        month = month_at(start)
        until = min(end, _next_month(start))
        duration = until - start
        total = db.get(UptimeMonth, (target, month))
        if total is None:
            db.add(
                UptimeMonth(
                    target=target,
                    month=month,
                    observed_seconds=duration,
                    up_seconds=duration if up else 0,
                )
            )
        else:
            total.observed_seconds += duration
            if up:
                total.up_seconds += duration
        start = until


def record(
    db: Session,
    key: str,
    site_id: int | None,
    at: int,
    result: Outcome,
) -> None:
    target = db.get(MonitorTarget, key)
    if target is None:
        target = MonitorTarget(
            key=key, site_id=site_id, checked_at=at, reason=result.reason
        )
        db.add(target)
        db.flush()
    else:
        if at <= target.checked_at:
            return
        continuous = (
            at - target.checked_at <= MAX_GAP
            and target.up is not None
            and result.up is not None
        )
        if continuous:
            assert target.up is not None
            _add_interval(db, key, target.checked_at, at, target.up)
        if target.incident_start is not None and (result.up is True or not continuous):
            incident = db.get(MonitorIncident, (key, target.incident_start))
            assert incident is not None
            incident.recovery_observed = continuous and result.up is True
            incident.ended_at = at if incident.recovery_observed else target.checked_at
            target.incident_start = None
    if result.up is False and target.incident_start is None:
        db.add(MonitorIncident(target=key, started_at=at, reason=result.reason))
        target.incident_start = at
    if result.up is not None:
        previous = (
            target.last_confirmed_up
            if target.last_confirmed_up is not None
            else target.up
        )
        if previous != result.up and (previous is not None or not result.up):
            _notify_transition(db, key, site_id, at, result)
        target.last_confirmed_up = result.up
    target.checked_at = at
    target.up = result.up
    target.reason = result.reason


def _notify_transition(
    db: Session, key: str, site_id: int | None, at: int, result: Outcome
) -> None:
    if site_id is None:
        if result.up is False:
            service = key.removeprefix("service:")
            notifications.publish(
                db,
                notifications.EventKind.SERVICE_DOWN,
                key,
                str(at),
                f"{service} is down. {result.reason}",
            )
        return
    site = db.get(Site, site_id)
    if site is None:
        return
    account = db.get(Account, site.account_id)
    if account is not None:
        kind = (
            notifications.EventKind.SITE_RECOVERED
            if result.up
            else notifications.EventKind.SITE_DOWN
        )
        status = "is responding again" if result.up else "is down"
        notifications.publish(
            db,
            kind,
            key,
            str(at),
            f"{site.domain} {status}. {result.reason}",
            account=account,
        )


def _row(
    key: str,
    label: str,
    target: MonitorTarget | None,
    total: UptimeMonth | None,
    now: int,
) -> UptimeRow:
    status: Literal["up", "down", "unknown"] = "unknown"
    reason = None
    if target is not None and target.checked_at >= now - MAX_GAP:
        reason = target.reason
        if target.up is not None:
            status = "up" if target.up else "down"
    observed = total.observed_seconds if total else 0
    up = total.up_seconds if total else 0
    return UptimeRow(
        key=key,
        label=label,
        status=status,
        checked_at=target.checked_at if target else None,
        reason=reason,
        uptime_percent=up * 100 / observed if observed else None,
        observed_seconds=observed,
        downtime_seconds=observed - up,
    )


def report(
    db: Session,
    month: str | None,
    before_id: str | None,
    now: int,
    *,
    owner_id: int | None = None,
) -> UptimeReport:
    month = month or month_at(now)
    query = (
        eligible_sites()
        .add_columns(MonitorTarget, UptimeMonth)
        .outerjoin(MonitorTarget, MonitorTarget.site_id == Site.id)
        .outerjoin(
            UptimeMonth,
            and_(UptimeMonth.target == MonitorTarget.key, UptimeMonth.month == month),
        )
        .order_by(Site.id.desc())
        .limit(PAGE_SIZE + 1)
    )
    if owner_id is not None:
        query = query.where(Account.owner_user_id == owner_id)
    if before_id is not None:
        query = query.where(Site.id < int(before_id))
    rows = list(db.execute(query))
    services = []
    if owner_id is None:
        services = [
            _row(target.key, target.key.removeprefix("service:"), target, total, now)
            for target, total in db.execute(
                select(MonitorTarget, UptimeMonth)
                .outerjoin(
                    UptimeMonth,
                    and_(
                        UptimeMonth.target == MonitorTarget.key,
                        UptimeMonth.month == month,
                    ),
                )
                .where(MonitorTarget.site_id.is_(None))
                .order_by(MonitorTarget.key)
            )
        ]
        for name in probes.SERVICES:
            if not any(row.label == name for row in services):
                services.append(_row(f"service:{name}", name, None, None, now))
    return UptimeReport(
        month=month,
        services=services,
        sites=[
            _row(f"site:{site.id}", site.domain, target, total, now)
            for site, target, total in rows[:PAGE_SIZE]
        ],
        next_before_id=str(rows[PAGE_SIZE - 1][0].id)
        if len(rows) > PAGE_SIZE
        else None,
    )


def incidents(
    db: Session,
    key: str,
    before: int | None,
    *,
    owner_id: int | None = None,
) -> IncidentPage | None:
    if key.startswith("site:"):
        value = key.removeprefix("site:")
        if (
            not value.isascii()
            or not value.isdecimal()
            or not 1 <= int(value) <= 2**63 - 1
        ):
            return None
        site = eligible_sites().where(Site.id == int(value))
        if owner_id is not None:
            site = site.where(Account.owner_user_id == owner_id)
        if db.scalar(site) is None:
            return None
        key = f"site:{int(value)}"
    elif owner_id is not None or not key.startswith("service:"):
        return None

    query = select(MonitorIncident).where(MonitorIncident.target == key)
    if before is not None:
        query = query.where(MonitorIncident.started_at < before)
    rows = list(
        db.scalars(
            query.order_by(MonitorIncident.started_at.desc()).limit(PAGE_SIZE + 1)
        )
    )
    return IncidentPage(
        items=[
            IncidentView(
                started_at=row.started_at,
                ended_at=row.ended_at,
                recovery_observed=row.recovery_observed,
                reason=row.reason,
            )
            for row in rows[:PAGE_SIZE]
        ],
        next_before=rows[PAGE_SIZE - 1].started_at if len(rows) > PAGE_SIZE else None,
    )


def _due_sites(engine: Engine, in_flight: Sequence[int], limit: int) -> list[SiteProbe]:
    with Session(engine) as db:
        return [
            SiteProbe.from_site(site, owner_id)
            for site, owner_id in db.execute(
                eligible_sites()
                .add_columns(Account.owner_user_id)
                .outerjoin(MonitorTarget, MonitorTarget.site_id == Site.id)
                .where(
                    Site.id.not_in(in_flight),
                    MonitorTarget.checked_at.is_(None)
                    | (MonitorTarget.checked_at <= int(time() - INTERVAL)),
                )
                .order_by(
                    func.coalesce(
                        MonitorTarget.checked_at, func.unixepoch(Site.created_at)
                    ),
                    Site.id,
                )
                .limit(limit)
            )
        ]


def _save_services(
    engine: Engine, names: list[str], results: Sequence[Outcome], at: int
) -> None:
    with Session(engine) as db, write_transaction(db, busy_timeout_ms=1000):
        for name, result in zip(names, results, strict=True):
            record(db, f"service:{name}", None, at, result)


def _save_sites(engine: Engine, checks: Sequence[SiteCheck]) -> None:
    with Session(engine) as db, write_transaction(db, busy_timeout_ms=1000):
        current = {
            site.id: SiteProbe.from_site(site, owner_id)
            for site, owner_id in db.execute(
                eligible_sites()
                .add_columns(Account.owner_user_id)
                .where(Site.id.in_([check.site.id for check in checks]))
            )
        }
        for check in checks:
            site = check.site
            if current.get(site.id) == site:
                record(db, f"site:{site.id}", site.id, check.at, check.result)


def _prune(engine: Engine, now: int) -> None:
    with Session(engine) as db, write_transaction(db, busy_timeout_ms=1000):
        month = month_cutoff(now)
        cut = int(datetime.fromisoformat(f"{month}-01").replace(tzinfo=UTC).timestamp())
        db.execute(delete(UptimeMonth).where(UptimeMonth.month < month))
        db.execute(delete(MonitorIncident).where(MonitorIncident.ended_at < cut))
        db.execute(
            delete(MonitorTarget).where(
                MonitorTarget.site_id.is_(None),
                MonitorTarget.checked_at < cut,
            )
        )


async def _run_services(
    engine: Engine, agent: AgentClient, stop: asyncio.Event
) -> None:
    loop = asyncio.get_running_loop()
    next_run = loop.time() + INTERVAL
    while not stop.is_set():
        try:
            async with asyncio.timeout_at(next_run):
                await stop.wait()
            return
        except TimeoutError:
            pass
        started = loop.time()
        try:
            names = await probes.service_names(agent)
            at = int(time())
            for start in range(0, len(names), PARALLEL_SERVICE_PROBES):
                if stop.is_set():
                    return
                batch = names[start : start + PARALLEL_SERVICE_PROBES]
                statuses = await asyncio.gather(
                    *(probes.check_service(agent, name) for name in batch)
                )
                await asyncio.to_thread(_save_services, engine, batch, statuses, at)
            if not stop.is_set():
                await asyncio.to_thread(_prune, engine, int(time()))
        except SQLAlchemyError:
            log.warning("Could not update service availability history")
        next_run = max(started + INTERVAL, loop.time())


async def _check_site(
    site: SiteProbe, tls: ssl.SSLContext, resolver: SiteResolver
) -> SiteCheck:
    result = await probes.check_site(
        site.domain, site.https, tls, resolver, site.owner_id
    )
    return SiteCheck(site, result, int(time()))


async def _run_sites(
    engine: Engine, stop: asyncio.Event, resolver: SiteResolver
) -> None:
    tls = ssl.create_default_context()
    loop = asyncio.get_running_loop()
    next_scan = loop.time() + INTERVAL
    pending: dict[asyncio.Task[SiteCheck], int] = {}
    async with asyncio.TaskGroup() as workers:
        stopped = workers.create_task(stop.wait())
        while pending or not stop.is_set():
            capacity = PARALLEL_SITE_PROBES - len(pending)
            if capacity and loop.time() >= next_scan and not stop.is_set():
                try:
                    # Fill free slots with the oldest due checks to limit their gap.
                    sites = await asyncio.to_thread(
                        _due_sites,
                        engine,
                        tuple(pending.values()),
                        capacity,
                    )
                except SQLAlchemyError:
                    log.warning("Could not load due site availability checks")
                    next_scan = loop.time() + SITE_SCAN_INTERVAL
                else:
                    if stop.is_set():
                        continue
                    for site in sites:
                        pending[
                            workers.create_task(_check_site(site, tls, resolver))
                        ] = site.id
                    if len(sites) < capacity:
                        next_scan = loop.time() + SITE_SCAN_INTERVAL

            # Free slots as soon as probes complete, even while others are pending.
            timeout = None
            waiters: list[asyncio.Task[SiteCheck] | asyncio.Task[bool]] = [*pending]
            if not stop.is_set():
                waiters.append(stopped)
                if len(pending) < PARALLEL_SITE_PROBES:
                    timeout = max(0.0, next_scan - loop.time())
            if not waiters:
                break
            done, _ = await asyncio.wait(
                waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED
            )
            completed = [task for task in pending if task in done]
            checks = [task.result() for task in completed]
            for task in completed:
                del pending[task]
            if checks:
                try:
                    await asyncio.to_thread(_save_sites, engine, checks)
                except SQLAlchemyError:
                    log.warning("Could not store site availability checks")


async def run(engine: Engine, agent: AgentClient, stop: asyncio.Event) -> None:
    resolver = SiteResolver(PARALLEL_SITE_PROBES)
    try:
        async with asyncio.TaskGroup() as workers:
            workers.create_task(_run_services(engine, agent, stop))
            workers.create_task(_run_sites(engine, stop, resolver))
    finally:
        resolver.close()
