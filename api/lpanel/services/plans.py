from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from hmac import digest
from sqlite3 import SQLITE_CONSTRAINT_FOREIGNKEY, SQLITE_CONSTRAINT_UNIQUE
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
)
from pydantic.json_schema import SkipJsonSchema
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from lpanel.models import Order, Plan
from lpanel.services.audit import audit

PlanPeriod = Literal["monthly", "yearly"]
Slug = Annotated[
    str, StringConstraints(max_length=128, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Currency = Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]
Amount = Annotated[int, Field(ge=0, le=2**63 - 1)]
SortOrder = Annotated[int, Field(ge=-(2**63), le=2**63 - 1)]


def _validate_text(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Text must be valid Unicode.") from exc
    return value


PlanText = Annotated[str, AfterValidator(_validate_text)]
ResourceLimit = Annotated[int, Field(ge=1, le=2**32 - 1)]


class LaravelLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    memory_mb: ResourceLimit
    cpu_percent: ResourceLimit
    tasks_max: ResourceLimit


class PlanTerms(BaseModel):
    model_config = ConfigDict(from_attributes=True, strict=True)

    slug: str
    name: str
    price_cents: int
    currency: str
    period: PlanPeriod
    disk_mb: int
    bandwidth_gb: int
    max_sites: int
    max_databases: int


class PlanSnapshot(PlanTerms):
    id: int

    def signup_revision(self, secret: str) -> str:
        message = f"lpanel-signup-plan:{self.model_dump_json()}"
        return digest(secret.encode(), message.encode(), "sha256").hex()


class PlanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    slug: Slug
    name: Name
    description: PlanText = ""
    price_cents: Amount
    currency: Currency
    period: PlanPeriod
    disk_mb: Amount
    bandwidth_gb: Amount
    max_sites: Amount
    max_databases: Amount
    laravel_limits: LaravelLimits | None = None
    features: list[PlanText] = Field(default_factory=list)
    is_public: bool = False
    sort_order: SortOrder = 0


class PlanUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    slug: Slug | SkipJsonSchema[None] = None
    name: Name | SkipJsonSchema[None] = None
    description: PlanText | SkipJsonSchema[None] = None
    price_cents: Amount | SkipJsonSchema[None] = None
    currency: Currency | SkipJsonSchema[None] = None
    period: PlanPeriod | SkipJsonSchema[None] = None
    disk_mb: Amount | SkipJsonSchema[None] = None
    bandwidth_gb: Amount | SkipJsonSchema[None] = None
    max_sites: Amount | SkipJsonSchema[None] = None
    max_databases: Amount | SkipJsonSchema[None] = None
    laravel_limits: LaravelLimits | None = None
    revision: Amount
    features: list[PlanText] | SkipJsonSchema[None] = None
    is_public: bool | SkipJsonSchema[None] = None
    sort_order: SortOrder | SkipJsonSchema[None] = None

    @field_validator("*", mode="before")
    @classmethod
    def require_value(cls, value: object, info: ValidationInfo) -> object:
        if value is None and info.field_name != "laravel_limits":
            raise ValueError("Omit the field to keep its current value.")
        return value


class PlanConflict(Exception):
    pass


def list_plans(db: Session, *, public_only: bool = False) -> Sequence[Plan]:
    query = select(Plan).order_by(Plan.sort_order, Plan.id)
    if public_only:
        query = query.where(Plan.is_public.is_(True))
    return db.scalars(query).all()


def find_public_plan(db: Session, slug: str) -> Plan | None:
    return db.scalar(select(Plan).where(Plan.slug == slug, Plan.is_public.is_(True)))


@contextmanager
def _write_plan(db: Session) -> Iterator[None]:
    try:
        with db.begin():
            db.connection(execution_options={"sqlite_begin_immediate": True})
            yield
    except IntegrityError as exc:
        code = getattr(exc.orig, "sqlite_errorcode", None)
        if code == SQLITE_CONSTRAINT_UNIQUE:
            raise PlanConflict("A plan with that slug already exists.") from exc
        if code == SQLITE_CONSTRAINT_FOREIGNKEY:
            raise PlanConflict(
                "This plan is referenced by an account or order."
            ) from exc
        raise


def create_plan(
    db: Session, data: PlanCreate, user_id: int | None, ip: str | None
) -> Plan:
    plan = Plan(**data.model_dump())
    with _write_plan(db):
        db.add(plan)
        db.flush()
        audit(db, "plan.create", f"plan:{plan.id}", user_id=user_id, ip=ip)
    return plan


def update_plan(
    db: Session, plan_id: int, data: PlanUpdate, user_id: int, ip: str
) -> Plan | None:
    changes = data.model_dump(exclude_unset=True, exclude={"revision"})
    with _write_plan(db):
        plan = db.get(Plan, plan_id, populate_existing=True)
        if plan is None:
            return None
        if data.revision != plan.revision:
            raise PlanConflict(
                "This plan changed. Cancel this edit and refresh the plan."
            )
        if not changes:
            return plan
        plan.revision += 1
        for field, value in changes.items():
            setattr(plan, field, value)
        audit(db, "plan.update", f"plan:{plan.id}", user_id=user_id, ip=ip)
    return plan


def delete_plan(db: Session, plan_id: int, user_id: int, ip: str) -> bool:
    with _write_plan(db):
        plan = db.get(Plan, plan_id)
        if plan is None:
            return False
        # Legacy pending rows may predate explicit confirmation. Preserve their
        # history without granting an unfinished signup a hold on the plan.
        live_order = db.scalar(
            select(Order.id)
            .where(
                Order.plan_id == plan_id,
                Order.status != "rejected",
                (Order.status != "pending") | Order.confirmed_at.is_not(None),
            )
            .limit(1)
        )
        if live_order is not None:
            raise PlanConflict("This plan is referenced by an account or order.")
        db.execute(
            update(Order)
            .where(Order.plan_id == plan_id)
            .values(plan_id=None, revision=Order.revision + 1)
        )
        db.delete(plan)
        audit(db, "plan.delete", f"plan:{plan.id}", user_id=user_id, ip=ip)
    return True
