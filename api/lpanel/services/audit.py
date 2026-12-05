from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from lpanel.models import AuditLog

READ_AUDIT_ACTION = "api_key.read"
ATTEMPT_AUDIT_ACTION = "api_key.attempt"
READ_AUDIT_LIMIT = 1000
ATTEMPT_AUDIT_LIMIT = 1000
_key_actor: ContextVar[tuple[int, str] | None] = ContextVar(
    "audit_key_actor", default=None
)


@contextmanager
def api_key_actor(user_id: int, key_id: str) -> Iterator[None]:
    token = _key_actor.set((user_id, key_id))
    try:
        yield
    finally:
        _key_actor.reset(token)


def actor_key_id(user_id: int | None) -> str | None:
    actor = _key_actor.get()
    return actor[1] if actor is not None and actor[0] == user_id else None


def audit_key_history(
    db: Session,
    user_id: int,
    key_id: str,
    ip: str | None,
    details: dict[str, object],
    *,
    read: bool = False,
) -> None:
    """Record bounded per-actor history while holding the SQLite write lock."""
    action = READ_AUDIT_ACTION if read else ATTEMPT_AUDIT_ACTION
    limit = READ_AUDIT_LIMIT if read else ATTEMPT_AUDIT_LIMIT
    history = (AuditLog.user_id == user_id) & (AuditLog.action == action)
    cutoff = (
        select(AuditLog.id)
        .where(history)
        .order_by(AuditLog.id.desc())
        .offset(limit - 1)
        .limit(1)
        .scalar_subquery()
    )
    db.execute(delete(AuditLog).where(history, AuditLog.id <= cutoff))
    db.add(
        AuditLog(
            action=action,
            target=f"api_key:{key_id}",
            user_id=user_id,
            ip=ip,
            details=details,
        )
    )


def audit(
    db: Session,
    action: str,
    target: str,
    *,
    user_id: int | None = None,
    ip: str | None = None,
    details: dict[str, object] | None = None,
    dispatch: bool = False,
) -> None:
    """Record safe metadata in the caller's transaction alongside the mutation."""
    metadata = details if details is not None else {}
    key_id = actor_key_id(user_id)
    if key_id is not None:
        if dispatch and user_id is not None:
            audit_key_history(
                db,
                user_id,
                key_id,
                ip,
                {"action": action, "target": target, "details": metadata},
            )
            return
        metadata = {**metadata, "api_key_id": key_id}
    db.add(
        AuditLog(
            action=action,
            target=target,
            user_id=user_id,
            ip=ip,
            details=metadata,
        )
    )
