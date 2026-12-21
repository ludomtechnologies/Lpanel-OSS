from asyncio import run
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, nullcontext
from hashlib import sha256
from hmac import digest
from importlib.resources import files
from json import loads
from pathlib import Path
from re import fullmatch
from secrets import token_hex
from sqlite3 import SQLITE_CONSTRAINT_FOREIGNKEY, SQLITE_CONSTRAINT_UNIQUE
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.models import Account, Order, Plan, User
from lpanel.services import accounts, hosted_config, php_policy, resellers, stripe
from lpanel.services.audit import audit

PlanPeriod = Literal["monthly", "yearly"]
Slug = Annotated[
    str, StringConstraints(max_length=128, pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Currency = Annotated[str, StringConstraints(pattern=r"^[A-Z]{3}$")]
MAX_SAFE_INTEGER = 2**53 - 1
Amount = Annotated[int, Field(ge=0, le=MAX_SAFE_INTEGER)]
DatabaseUserConnections = Annotated[int, Field(ge=1, le=100)]
CronJobLimit = Annotated[int, Field(ge=0, le=20)]
SortOrder = Annotated[int, Field(ge=-MAX_SAFE_INTEGER, le=MAX_SAFE_INTEGER)]
_PlanIdInteger = Annotated[int, Field(ge=1, le=2**63 - 1)]
_PLAN_ID_PATTERN = r"^[1-9][0-9]{0,18}$"
_PlanIdDecimal = Annotated[str, StringConstraints(pattern=_PLAN_ID_PATTERN)]


def _parse_plan_id(value: object) -> object:
    if isinstance(value, str) and fullmatch(_PLAN_ID_PATTERN, value):
        return int(value)
    return value


PlanOrderId = Annotated[
    _PlanIdInteger,
    BeforeValidator(
        _parse_plan_id, json_schema_input_type=_PlanIdInteger | _PlanIdDecimal
    ),
]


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


class RuntimeLimits(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    memory_mb: int = Field(ge=64, le=65536)
    cpu_percent: int = Field(ge=1, le=6400)
    tasks_max: int = Field(ge=1, le=4096)
    build_minutes: int = Field(default=5, ge=1, le=30)


class PlanTerms(BaseModel):
    model_config = ConfigDict(from_attributes=True, strict=True)

    slug: str
    name: str
    price_cents: int
    currency: str
    period: PlanPeriod
    disk_mb: int
    bandwidth_gb: int
    inode_limit: int | None = None
    dedicated_ips: int = 0
    max_sites: int
    max_databases: int


class PlanSnapshot(PlanTerms):
    id: int

    def signup_revision(self, secret: str) -> str:
        message = f"lpanel-signup-plan:{self.model_dump_json()}"
        return digest(secret.encode(), message.encode(), "sha256").hex()


MailQuotaMb = Annotated[int, Field(ge=0, le=1_048_576)]
DomainAttachmentLimit = Annotated[int, Field(ge=0, le=50)]


_ACCOUNT_LIMIT_BOUNDS: dict[str, tuple[int, int]] = loads(
    files("lpanel").joinpath("account_resource_limits.json").read_text()
)


def _account_limit(name: str) -> Any:
    minimum, maximum = _ACCOUNT_LIMIT_BOUNDS[name]
    return Field(default=None, ge=minimum, le=maximum)


class AccountResourceLimits(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    cpu_percent: int | None = _account_limit("cpu_percent")
    memory_max_mb: int | None = _account_limit("memory_max_mb")
    memory_high_mb: int | None = _account_limit("memory_high_mb")
    io_weight: int | None = _account_limit("io_weight")
    io_read_mib_s: int | None = _account_limit("io_read_mib_s")
    io_write_mib_s: int | None = _account_limit("io_write_mib_s")
    tasks_max: int | None = _account_limit("tasks_max")

    @model_validator(mode="after")
    def check_memory_limits(self) -> "AccountResourceLimits":
        if (
            self.memory_max_mb is not None
            and self.memory_high_mb is not None
            and self.memory_high_mb > self.memory_max_mb
        ):
            raise ValueError("Memory high must be at most memory max.")
        return self


class PlanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    slug: Slug
    name: Name
    description: PlanText = ""
    price_cents: Amount
    currency: Currency
    period: PlanPeriod
    disk_mb: resellers.DiskMb
    mail_quota_mb: MailQuotaMb | None = None
    bandwidth_gb: Amount
    inode_limit: resellers.InodeLimit | None = None
    dedicated_ips: resellers.DedicatedIpLimit = 0
    max_sites: Amount
    max_domain_attachments: DomainAttachmentLimit = 10
    max_databases: Amount
    max_cron_jobs: CronJobLimit = 5
    max_db_user_connections: DatabaseUserConnections = 20
    allow_remote_mysql: bool = False
    max_remote_mysql_sources: Annotated[int, Field(ge=1, le=32)] = 5
    laravel_limits: LaravelLimits | None = None
    runtime_limits: RuntimeLimits | None = None
    resource_limits: AccountResourceLimits | None = None
    allow_node: bool = True
    allow_python: bool = True
    allow_redis: bool = True
    ssh_enabled: bool = False
    php_allowed_versions: php_policy.PhpAllowlist = Field(default_factory=list)
    php_default_version: php_policy.PhpVersion | None = None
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
    disk_mb: resellers.DiskMb | SkipJsonSchema[None] = None
    mail_quota_mb: MailQuotaMb | None = None
    bandwidth_gb: Amount | SkipJsonSchema[None] = None
    inode_limit: resellers.InodeLimit | None = None
    dedicated_ips: resellers.DedicatedIpLimit | SkipJsonSchema[None] = None
    max_sites: Amount | SkipJsonSchema[None] = None
    max_domain_attachments: DomainAttachmentLimit | SkipJsonSchema[None] = None
    max_databases: Amount | SkipJsonSchema[None] = None
    max_cron_jobs: CronJobLimit | SkipJsonSchema[None] = None
    max_db_user_connections: DatabaseUserConnections | SkipJsonSchema[None] = None
    allow_remote_mysql: bool | SkipJsonSchema[None] = None
    max_remote_mysql_sources: (
        Annotated[int, Field(ge=1, le=32)] | SkipJsonSchema[None]
    ) = None
    laravel_limits: LaravelLimits | None = None
    runtime_limits: RuntimeLimits | None = None
    resource_limits: AccountResourceLimits | None = None
    allow_node: bool | SkipJsonSchema[None] = None
    allow_python: bool | SkipJsonSchema[None] = None
    allow_redis: bool | SkipJsonSchema[None] = None
    ssh_enabled: bool | SkipJsonSchema[None] = None
    php_allowed_versions: php_policy.PhpAllowlist | SkipJsonSchema[None] = None
    php_default_version: php_policy.PhpVersion | None = None
    revision: Amount
    features: list[PlanText] | SkipJsonSchema[None] = None
    is_public: bool | SkipJsonSchema[None] = None
    sort_order: SortOrder | SkipJsonSchema[None] = None

    @field_validator("*", mode="before")
    @classmethod
    def require_value(cls, value: object, info: ValidationInfo) -> object:
        if value is None and info.field_name not in {
            "laravel_limits",
            "runtime_limits",
            "resource_limits",
            "mail_quota_mb",
            "inode_limit",
            "php_default_version",
        }:
            raise ValueError("Omit the field to keep its current value.")
        return value


class ResellerPlanFields(resellers.PlanCapacity):
    php_allowed_versions: php_policy.PhpAllowlist = Field(default_factory=list)
    php_default_version: php_policy.PhpVersion | None = None
    name: resellers.Name
    description: Annotated[PlanText, Field(max_length=4096)] = ""
    price_cents: Amount
    currency: Currency
    period: PlanPeriod


class ResellerPlanUpdate(ResellerPlanFields):
    revision: Amount


class PlanConflict(Exception):
    pass


class PlanOrder(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    ids: list[PlanOrderId]
    revision: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class PlanReorder(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    expected_ids: list[PlanOrderId]
    ids: list[PlanOrderId]


def list_plans(
    db: Session, *, public_only: bool = False, reseller_id: int | None = None
) -> Sequence[Plan]:
    query = select(Plan).order_by(Plan.sort_order, Plan.id)
    if public_only:
        query = query.where(Plan.is_public.is_(True), Plan.reseller_id.is_(None))
    if reseller_id is not None:
        query = query.where(Plan.reseller_id == reseller_id)
    return db.scalars(query).all()


def order_revision(plans: Sequence[Plan]) -> str:
    return sha256(
        ",".join(f"{plan.id}:{plan.sort_order}" for plan in plans).encode()
    ).hexdigest()


def find_public_plan(db: Session, slug: str) -> Plan | None:
    return db.scalar(
        select(Plan).where(
            Plan.slug == slug, Plan.is_public.is_(True), Plan.reseller_id.is_(None)
        )
    )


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
    db: Session,
    data: PlanCreate | ResellerPlanFields,
    user_id: int | None,
    ip: str | None,
    *,
    agent: AgentClient | None = None,
) -> Plan:
    requested = set(data.php_allowed_versions)
    if data.php_default_version is not None:
        requested.add(data.php_default_version)
    installed = _installed_for_policy(agent, requested)
    with _write_plan(db):
        if isinstance(data, PlanCreate):
            plan = Plan(**data.model_dump())
        else:
            assert user_id is not None
            allocation = resellers.require_management(db, user_id, "plans")
            if resellers.plan_count(db, user_id) >= allocation.max_plans:
                raise resellers.ResellerConflict(
                    "The reseller's plan allocation is full."
                )
            fields = PlanCreate(slug=f"reseller-{token_hex(16)}", **data.model_dump())
            plan = Plan(reseller_id=user_id, **fields.model_dump())
            resellers.require_plan_capacity(plan, allocation)
        _validate_php_policy(db, plan, installed, requested)
        _validate_billing_price(db, plan)
        db.add(plan)
        db.flush()
        audit(db, "plan.create", f"plan:{plan.id}", user_id=user_id, ip=ip)
    return plan


def _validate_billing_price(db: Session, plan: Plan) -> None:
    from lpanel.services import billing

    if plan.reseller_id is not None or plan.price_cents == 0:
        return
    rules = billing.policy(db)
    if rules.enabled:
        try:
            billing.invoice_tax(plan.price_cents, plan.currency, rules.tax_basis_points)
        except stripe.StripeError as exc:
            raise PlanConflict(str(exc)) from exc


def _installed_for_policy(agent: AgentClient | None, requested: set[str]) -> list[str]:
    if not requested:
        return []
    if agent is None:
        raise PlanConflict("Installed PHP versions are unavailable.")
    installed, _ = run(php_policy.installed(agent))
    return installed


def _validate_php_policy(
    db: Session, plan: Plan, installed: list[str], requested: set[str]
) -> None:
    try:
        php_policy.validate_policy(db, plan, installed, check_installed=requested)
    except php_policy.PhpPolicyError as exc:
        raise PlanConflict(str(exc)) from exc


def update_plan(
    db: Session,
    plan_id: int,
    data: PlanUpdate | ResellerPlanUpdate,
    user_id: int,
    ip: str,
    *,
    agent: AgentClient,
    database_path: Path,
) -> Plan | None:
    from lpanel.services import databases, remote_mysql

    changes = data.model_dump(exclude_unset=True, exclude={"revision"})
    delegated = isinstance(data, ResellerPlanUpdate)
    policy_change = bool(changes.keys() & php_policy.POLICY_FIELDS)
    remote_change = bool(
        changes.keys() & {"allow_remote_mysql", "max_remote_mysql_sources"}
    )
    update_limits = (
        isinstance(data, PlanUpdate) and data.max_db_user_connections is not None
    )
    with (
        hosted_config.lock(db, database_path, rebuild=True)
        if update_limits
        or policy_change
        or remote_change
        or (isinstance(data, PlanUpdate) and data.max_cron_jobs is not None)
        or changes.keys()
        & {"disk_mb", "bandwidth_gb", "inode_limit", "dedicated_ips", "resource_limits"}
        else nullcontext()
    ):
        with db.begin():
            plan = db.get(Plan, plan_id, populate_existing=True)
            if plan is None or (delegated and plan.reseller_id != user_id):
                return None
            if delegated:
                resellers.require_management(db, user_id, "plans")
            _require_revision(plan, data.revision)
            if not changes:
                return plan
            remote_users: list[str] = []
            remote_limit = plan.remote_mysql_source_limit
            if isinstance(data, PlanUpdate) and remote_change:
                enabled = (
                    plan.allow_remote_mysql
                    if data.allow_remote_mysql is None
                    else data.allow_remote_mysql
                )
                new_limit = (
                    data.max_remote_mysql_sources or plan.max_remote_mysql_sources
                )
                remote_limit = new_limit if enabled else 0
                if remote_limit < plan.remote_mysql_source_limit:
                    remote_users = list(
                        db.scalars(
                            select(Account.username).where(Account.plan_id == plan_id)
                        )
                    )
            requested = set(data.php_allowed_versions or ()) - set(
                plan.php_allowed_versions or ()
            )
            if (
                data.php_default_version is not None
                and data.php_default_version != plan.php_default_version
            ):
                requested.add(data.php_default_version)
            limit = (
                data.max_db_user_connections if isinstance(data, PlanUpdate) else None
            )
        try:
            remote_mysql.check_source_limit(agent, remote_users, remote_limit)
        except databases.DatabaseConflict as error:
            raise PlanConflict(str(error)) from None
        installed = _installed_for_policy(agent, requested)
        with (
            accounts.change_database_connection_limits(
                db, agent, limit, Account.plan_id == plan_id
            ),
            _write_plan(db),
        ):
            plan = db.get(Plan, plan_id, populate_existing=True)
            if plan is None or (delegated and plan.reseller_id != user_id):
                raise PlanConflict("This plan was deleted. Refresh the plan list.")
            _require_revision(plan, data.revision)
            if delegated:
                resellers.require_management(db, user_id, "plans")
            quota_changed = any(
                field in changes and getattr(plan, field) != changes[field]
                for field in ("disk_mb", "bandwidth_gb", "inode_limit", "dedicated_ips")
            )
            previous_capacity = resellers.AllocatedCapacity.model_validate(plan)
            previous_sites = plan.max_sites
            previous_databases = plan.max_databases
            plan.revision += 1
            for field, value in changes.items():
                setattr(plan, field, value)
            if changes.keys() & {"price_cents", "currency"}:
                _validate_billing_price(db, plan)
            if policy_change:
                _validate_php_policy(db, plan, installed, requested)
            desired_capacity = resellers.AllocatedCapacity.model_validate(plan)
            increases = desired_capacity.increases_from(previous_capacity)
            if plan.reseller_id is not None:
                if plan.is_public:
                    raise PlanConflict("Reseller plans are private.")
                checks = increases.copy()
                if plan.max_sites > previous_sites:
                    checks.add("max_sites")
                if plan.max_databases > previous_databases:
                    checks.add("max_databases")
                resellers.require_plan_capacity(
                    plan, resellers.allocation(db, plan.reseller_id), checks=checks
                )
            if quota_changed:
                for account in db.scalars(
                    select(Account)
                    .join(User, User.id == Account.owner_user_id)
                    .where(Account.plan_id == plan_id, User.reseller_id.is_not(None))
                ):
                    resellers.remember_applied_capacity(account, previous_capacity)
                db.flush()
                if (
                    not plan.dedicated_ips
                    and db.scalar(
                        select(Account.id)
                        .where(
                            Account.plan_id == plan_id,
                            Account.dedicated_ip.is_not(None),
                        )
                        .limit(1)
                    )
                    is not None
                ):
                    raise PlanConflict(
                        "Release dedicated IPs before removing them from this plan."
                    )
                try:
                    resellers.require_plan_account_capacity(db, plan_id, increases)
                except resellers.ResellerConflict as exc:
                    raise PlanConflict(str(exc)) from exc
            audit(db, "plan.update", f"plan:{plan.id}", user_id=user_id, ip=ip)
    return plan


def _require_revision(plan: Plan, revision: int) -> None:
    if plan.revision != revision:
        raise PlanConflict("This plan changed. Cancel this edit and refresh the plan.")


def reorder_plans(
    db: Session, data: PlanOrder | PlanReorder, user_id: int, ip: str
) -> list[Plan]:
    with _write_plan(db):
        current = list_plans(db)
        matches = (
            data.revision == order_revision(current)
            if isinstance(data, PlanOrder)
            else data.expected_ids == [plan.id for plan in current]
        )
        if not matches:
            raise PlanConflict(
                "The plan order changed. Review the current order and try again."
            )
        plans_by_id = {plan.id: plan for plan in current}
        if len(data.ids) != len(current) or set(data.ids) != plans_by_id.keys():
            raise PlanConflict("The new order must include every plan exactly once.")
        ordered = [plans_by_id[plan_id] for plan_id in data.ids]
        for index, plan in enumerate(ordered):
            if plan.sort_order != index:
                plan.sort_order = index
                plan.revision += 1
        audit(db, "plan.reorder", "plans", user_id=user_id, ip=ip)
    return ordered


def delete_plan(
    db: Session, plan_id: int, user_id: int, ip: str, *, delegated: bool = False
) -> bool:
    with _write_plan(db):
        plan = db.get(Plan, plan_id)
        if plan is None or (delegated and plan.reseller_id != user_id):
            return False
        if delegated:
            resellers.require_management(db, user_id, "plans")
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
