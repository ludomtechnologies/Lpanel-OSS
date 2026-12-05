from datetime import datetime, timedelta
from ipaddress import IPv6Address, ip_address, ip_network

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session

from lpanel.models import LoginEvent

RETENTION = timedelta(days=30)
MAX_SUCCESSES_PER_OWNER = 10_000
MAX_FAILURES_PER_OWNER = 1_000
MAX_UNATTRIBUTED_FAILURES = 10_000
MAX_AGGREGATE_SOURCES_PER_DAY = 256
THROTTLE_LOG_INTERVAL = timedelta(minutes=1)


def ip_bucket(ip: str) -> str:
    try:
        address = ip_address(ip)
    except ValueError:
        return ip
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ip_network((address, 64), strict=False))
    return str(address)


def _aggregate_failure(db: Session, event: LoginEvent) -> None:
    day = event.occurred_at.date()
    address = ip_bucket(event.ip) if event.ip else None
    # A throttled event's bucket contains its panel role and source only.
    kind = "failure"
    if event.throttle_bucket and event.throttle_scope:
        role = event.throttle_bucket.split(":", 1)[0]
        kind = f"{role}:{event.throttle_scope}"
    key = f"source:{kind}:{address or ''}"
    day_keys = select(LoginEvent.id).where(LoginEvent.aggregate_day == day)
    if (
        db.scalar(
            day_keys.where(LoginEvent.aggregate_key.startswith("source:"))
            .offset(MAX_AGGREGATE_SOURCES_PER_DAY - 1)
            .limit(1)
        )
        is not None
        and db.scalar(
            day_keys.where(
                LoginEvent.source == event.source, LoginEvent.aggregate_key == key
            )
        )
        is None
    ):
        # Keep counting previously unseen sources in a fixed number of rows.
        key = f"overflow:{kind}"
        address = None
    row = insert(LoginEvent).values(
        source=event.source,
        external=event.external,
        occurred_at=event.occurred_at,
        first_seen_at=event.occurred_at,
        ip=address,
        success=False,
        two_factor_used=event.two_factor_used,
        throttle_scope=event.throttle_scope,
        aggregate_day=day,
        aggregate_key=key,
    )
    db.execute(
        row.on_conflict_do_update(
            index_elements=[
                LoginEvent.aggregate_day,
                LoginEvent.source,
                LoginEvent.aggregate_key,
            ],
            index_where=LoginEvent.aggregate_day.is_not(None),
            set_={
                "attempt_count": LoginEvent.attempt_count + 1,
                "first_seen_at": func.min(
                    LoginEvent.first_seen_at, row.excluded.first_seen_at
                ),
                "occurred_at": func.max(
                    LoginEvent.occurred_at, row.excluded.occurred_at
                ),
            },
        )
    )


def record(db: Session, event: LoginEvent, now: datetime) -> bool:
    """Record an event under the caller's write lock. Return whether it got a raw row."""
    if (
        event.journal_cursor is not None
        and db.scalar(
            select(LoginEvent.id).where(
                LoginEvent.journal_cursor == event.journal_cursor
            )
        )
        is not None
    ):
        return False

    group = select(LoginEvent.id).where(
        LoginEvent.user_id == event.user_id,
        LoginEvent.success.is_(event.success),
        LoginEvent.aggregate_day.is_(None),
    )
    if not event.success and event.user_id is None:
        raw_budget_used = group.where(LoginEvent.occurred_at >= now - RETENTION)
        recent_sample = (
            event.throttle_bucket is not None
            and db.scalar(
                select(LoginEvent.id)
                .where(
                    LoginEvent.throttle_bucket == event.throttle_bucket,
                    LoginEvent.occurred_at > now - THROTTLE_LOG_INTERVAL,
                )
                .limit(1)
            )
            is not None
        )
        if (
            recent_sample
            or db.scalar(raw_budget_used.offset(MAX_UNATTRIBUTED_FAILURES - 1).limit(1))
            is not None
        ):
            _aggregate_failure(db, event)
            return False
        # Keep raw samples until expiration so a source rotation cannot create
        # an unbounded stream of audit rows by reclaiming sample slots.
        db.add(event)
        db.flush([event])
        return True

    db.add(event)
    db.flush([event])
    capacity = MAX_SUCCESSES_PER_OWNER if event.success else MAX_FAILURES_PER_OWNER
    excess = group.order_by(LoginEvent.occurred_at.desc(), LoginEvent.id.desc()).offset(
        capacity
    )
    db.execute(delete(LoginEvent).where(LoginEvent.id.in_(excess)))
    return True
