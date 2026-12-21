from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from lpanel.models import Setting, User

POLICY_KEY = "auth.two_factor"


class PolicyInput(BaseModel):
    require_admins: bool
    require_clients: bool
    grace_days: int = Field(ge=0, le=90)


class Policy(BaseModel):
    admin_deadline: datetime | None = None
    client_deadline: datetime | None = None
    grace_days: int = 7


def read_policy(db: Session) -> Policy:
    row = db.get(Setting, POLICY_KEY, populate_existing=True)
    return Policy.model_validate(row.value) if row else Policy()


def save_policy(db: Session, data: PolicyInput, now: datetime) -> Policy:
    current = read_policy(db)
    deadline = now.replace(tzinfo=UTC) + timedelta(days=data.grace_days)
    policy = Policy(
        admin_deadline=(current.admin_deadline or deadline)
        if data.require_admins
        else None,
        client_deadline=(current.client_deadline or deadline)
        if data.require_clients
        else None,
        grace_days=data.grace_days,
    )
    db.merge(Setting(key=POLICY_KEY, value=policy.model_dump(mode="json")))
    return policy


def enrollment_deadline(db: Session, user: User) -> datetime | None:
    if user.role not in {"admin", "client"}:
        return None
    policy = read_policy(db)
    return policy.admin_deadline if user.role == "admin" else policy.client_deadline


def enrollment_required(db: Session, user: User, now: datetime) -> bool:
    if user.two_factor_enabled:
        return False
    deadline = enrollment_deadline(db, user)
    return deadline is not None and deadline <= now.replace(tzinfo=UTC)
