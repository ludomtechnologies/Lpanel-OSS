import asyncio
import logging
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    ValidationError,
)
from sqlalchemy import Engine, case, delete, distinct, func, select, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    LoginEvent,
    LoginJournalCheckpoint,
    MailSettings,
    Site,
    TwoFactorResult,
)
from lpanel.services import login_history
from lpanel.services.auth import utcnow
from lpanel.services.login_history import RETENTION
from lpanel.services.mail import PublishedMail

PRUNE_BATCH = 2048
POLL_INTERVAL = 30
PAGE_SIZE = 50
LOGGER = logging.getLogger(__name__)
Cursor = Annotated[str, Field(pattern=r"^[a-zA-Z0-9=;_-]{1,512}$")]
ExternalSource = Literal["ssh", "ftp", "mail"]
EPOCH = datetime(1970, 1, 1)
Timestamp = Annotated[int, Field(ge=0, le=253402300799999999, strict=True)]


class LoginEventView(BaseModel):
    id: str
    principal: str | None
    source: Literal["panel", "ssh", "ftp", "mail"]
    occurred_at: datetime
    ip: str | None
    success: bool
    two_factor_used: bool | None
    two_factor_result: TwoFactorResult | None = None
    first_seen_at: datetime | None
    attempt_count: int
    throttle_scope: Literal["ip", "pair"] | None
    user_agent: str | None = None
    recent_ip_failures: int | None = None


class LoginPage(BaseModel):
    items: list[LoginEventView]
    next_before_id: str | None


class JournalEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cursor: Cursor
    timestamp_us: Timestamp
    source: ExternalSource
    principal: str | None = Field(pattern=r"^[a-zA-Z0-9@_.+-]{1,320}$")
    ip: IPvAnyAddress | None
    success: bool
    attributable: bool


class JournalBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[JournalEvent] = Field(max_length=128)
    cursor: Cursor | None
    more: bool
    until_us: Timestamp


class LoginFilters(BaseModel):
    principal: Annotated[str, Field(min_length=1, max_length=320)] | None = None
    ip: Annotated[str, Field(min_length=1, max_length=64)] | None = None
    result: Literal["success", "failed", "locked"] | None = None
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None


class LoginSummary(BaseModel):
    failed: int
    unique_ips: int
    throttled: int
    approximate: bool


def login_summary(db: Session) -> LoginSummary:
    since = utcnow() - timedelta(days=1)
    failed, unique_ips, throttled, approximate = (
        db.execute(
            select(
                func.coalesce(
                    func.sum(
                        case(
                            (LoginEvent.success.is_(False), LoginEvent.attempt_count),
                            else_=0,
                        )
                    ),
                    0,
                ),
                func.count(distinct(LoginEvent.ip)),
                func.count(
                    distinct(
                        case((LoginEvent.throttle_scope.is_not(None), LoginEvent.ip))
                    )
                ),
                func.max(case((LoginEvent.first_seen_at < since, 1), else_=0)),
            ).where(LoginEvent.occurred_at >= since)
        )
        .one()
        ._t
    )
    return LoginSummary(
        failed=failed,
        unique_ips=unique_ips,
        throttled=throttled,
        approximate=bool(approximate),
    )


def list_events(
    db: Session,
    owner: int | None,
    before_id: str | None,
    filters: LoginFilters | None = None,
) -> LoginPage:
    query = select(LoginEvent).where(LoginEvent.occurred_at >= utcnow() - RETENTION)
    if owner is not None:
        query = query.where(LoginEvent.user_id == owner)
    if before_id is not None:
        cursor = db.execute(
            query.with_only_columns(LoginEvent.occurred_at, LoginEvent.id).where(
                LoginEvent.id == int(before_id)
            )
        ).one_or_none()
        if cursor is None:
            return LoginPage(items=[], next_before_id=None)
        query = query.where(
            tuple_(LoginEvent.occurred_at, LoginEvent.id) < tuple_(*cursor)
        )
    if filters:
        if filters.principal:
            query = query.where(
                LoginEvent.principal.icontains(filters.principal, autoescape=True)
            )
        if filters.ip:
            query = query.where(LoginEvent.ip.icontains(filters.ip, autoescape=True))
        if filters.result == "success":
            query = query.where(LoginEvent.success.is_(True))
        elif filters.result == "failed":
            query = query.where(
                LoginEvent.success.is_(False), LoginEvent.throttle_scope.is_(None)
            )
        elif filters.result == "locked":
            query = query.where(LoginEvent.throttle_scope.is_not(None))
        if filters.since:
            query = query.where(
                LoginEvent.occurred_at
                >= filters.since.astimezone(UTC).replace(tzinfo=None)
            )
        if filters.until:
            query = query.where(
                LoginEvent.occurred_at
                < filters.until.astimezone(UTC).replace(tzinfo=None)
            )
    rows = list(
        db.scalars(
            query.order_by(LoginEvent.occurred_at.desc(), LoginEvent.id.desc()).limit(
                PAGE_SIZE + 1
            )
        )
    )
    failures: dict[str | None, int] = {}
    addresses = {row.ip for row in rows[:PAGE_SIZE] if row.ip and not row.success}
    if filters is not None and addresses:
        failures = dict(
            db.execute(
                select(LoginEvent.ip, func.sum(LoginEvent.attempt_count))
                .where(
                    LoginEvent.occurred_at >= utcnow() - timedelta(days=1),
                    LoginEvent.success.is_(False),
                    LoginEvent.ip.in_(addresses),
                )
                .group_by(LoginEvent.ip)
            )
            .tuples()
            .all()
        )
    return LoginPage(
        items=[
            LoginEventView(
                id=str(row.id),
                principal=row.principal,
                source=row.source,
                occurred_at=row.occurred_at.replace(tzinfo=UTC),
                ip=row.ip,
                success=row.success,
                two_factor_used=row.two_factor_used,
                two_factor_result=row.two_factor_result,
                first_seen_at=(
                    row.first_seen_at.replace(tzinfo=UTC) if row.first_seen_at else None
                ),
                attempt_count=row.attempt_count,
                throttle_scope=row.throttle_scope,
                user_agent=row.user_agent if filters is not None else None,
                recent_ip_failures=failures.get(row.ip)
                if row.ip is not None and not row.success
                else None,
            )
            for row in rows[:PAGE_SIZE]
        ],
        next_before_id=str(rows[PAGE_SIZE - 1].id) if len(rows) > PAGE_SIZE else None,
    )


def _owner(db: Session, event: JournalEvent, occurred: datetime) -> int | None:
    # Account and site creation timestamps have one-second resolution. Exclude
    # that entire second when attributing records for a reused username/domain.
    before = occurred - timedelta(seconds=1)
    if not event.attributable or event.principal is None:
        return None
    if event.source == "ssh":
        return db.scalar(
            select(Account.owner_user_id).where(
                Account.username == event.principal, Account.created_at <= before
            )
        )
    if event.source == "mail":
        local, separator, domain = event.principal.lower().partition("@")
        if not separator:
            return None
        row = db.execute(
            select(Account.owner_user_id, MailSettings)
            .join(Site, Site.account_id == Account.id)
            .join(MailSettings, MailSettings.site_id == Site.id)
            .where(
                Site.domain == domain,
                Site.created_at <= before,
                Account.created_at <= before,
            )
        ).one_or_none()
        if row is not None:
            owner, settings = row._t
            if any(
                mailbox.local == local
                for mailbox in PublishedMail.from_record(settings).mailboxes
            ):
                return owner
    return None


def _checkpoint(engine: Engine) -> tuple[str | None, str | None]:
    with Session(engine) as db:
        state = db.get(LoginJournalCheckpoint, 1)
        if state is None:
            return None, None
        cursor = state.cursor if state.updated_at >= utcnow() - RETENTION else None
        return state.cursor, cursor


def store_journal_batch(
    engine: Engine, previous: str | None, batch: JournalBatch
) -> None:
    if batch.cursor is None or batch.cursor == previous:
        return
    now = utcnow()
    until = min(batch.until_us, (now - EPOCH) // timedelta(microseconds=1))
    if any(event.timestamp_us > until for event in batch.events):
        raise AgentProtocolError("Login journal batch extends beyond its cutoff.")
    with Session(engine) as db, write_transaction(db):
        state = db.get(LoginJournalCheckpoint, 1)
        if (state.cursor if state else None) != previous:
            return
        seen: set[str] = set()
        for event in batch.events:
            if event.cursor == previous or event.cursor in seen:
                continue
            seen.add(event.cursor)
            occurred = EPOCH + timedelta(microseconds=event.timestamp_us)
            if occurred < now - RETENTION:
                continue
            login_history.record(
                db,
                LoginEvent(
                    user_id=_owner(db, event, occurred),
                    principal=event.principal,
                    source=event.source,
                    external=True,
                    occurred_at=occurred,
                    ip=str(event.ip) if event.ip else None,
                    success=event.success,
                    two_factor_used=None,
                    journal_cursor=event.cursor,
                ),
                now,
            )
        if state is None:
            db.add(LoginJournalCheckpoint(id=1, cursor=batch.cursor, updated_at=now))
        else:
            state.cursor = batch.cursor
            state.updated_at = now


def prune(engine: Engine) -> None:
    now = utcnow()
    expired = (
        select(LoginEvent.id)
        .where(LoginEvent.occurred_at < now - RETENTION)
        .order_by(LoginEvent.occurred_at, LoginEvent.id)
        .limit(PRUNE_BATCH)
    )
    with Session(engine) as db, write_transaction(db):
        db.execute(delete(LoginEvent).where(LoginEvent.id.in_(expired)))


async def run(engine: Engine, agent: AgentClient, stop: asyncio.Event) -> None:
    delay = POLL_INTERVAL
    while not stop.is_set():
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=delay)
        if stop.is_set():
            return
        delay = POLL_INTERVAL
        try:
            await asyncio.to_thread(prune, engine)
            previous, cursor = await asyncio.to_thread(_checkpoint, engine)
            result = await agent.call(
                "system.login_events",
                {"cursor": cursor} if cursor else {},
                response_timeout=5,
            )
            try:
                batch = JournalBatch.model_validate(result)
            except ValidationError:
                raise AgentProtocolError("Invalid login journal batch.") from None
            await asyncio.to_thread(store_journal_batch, engine, previous, batch)
            if batch.more and batch.cursor != previous:
                delay = 1
        except (AgentError, SQLAlchemyError):
            LOGGER.debug("Could not update login history.")
