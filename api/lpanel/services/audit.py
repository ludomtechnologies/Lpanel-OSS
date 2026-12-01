from sqlalchemy.orm import Session

from lpanel.models import AuditLog


def audit(
    db: Session,
    action: str,
    target: str,
    *,
    user_id: int | None = None,
    ip: str | None = None,
    details: dict[str, object] | None = None,
) -> None:
    """Record safe metadata in the caller's transaction alongside the mutation."""
    db.add(
        AuditLog(
            action=action,
            target=target,
            user_id=user_id,
            ip=ip,
            details=details if details is not None else {},
        )
    )
