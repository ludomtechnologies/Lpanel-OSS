from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from lpanel.models import Plan
from lpanel.routers.admin.accounts import ReferenceId
from lpanel.routers.admin.orders import order_errors
from lpanel.routers.admin.sites import site_errors
from lpanel.routers.auth import too_many_attempts
from lpanel.routers.dependencies import (
    Client,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_license_active,
)
from lpanel.services import auth, orders, plans

router = APIRouter()
LICENSE_RESTRICTED = {"model": LicenseRestrictionResponse}


class ClientUpgradePlan(plans.PlanTerms):
    plan_revision: str


class ClientPlanOrder(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    plan_slug: plans.Slug
    plan_revision: str = Field(pattern=r"^[a-f0-9]{64}$")


class ClientUpgradeOrderCreate(ClientPlanOrder):
    account_id: ReferenceId


class ClientReplacementOrderCreate(ClientPlanOrder):
    rejected_order_id: ReferenceId = Field(
        description="ID of the rejected or failed order being replaced."
    )
    primary_domain: str = Field(min_length=1, max_length=253)


class ClientOrderReceipt(BaseModel):
    id: int


class ClientAccountUpgrade(BaseModel):
    account_id: int
    username: str
    current_plan_name: str
    provisioned_disk_mb: int | None
    plans: list[ClientUpgradePlan]
    pending_order_id: int | None


class ClientReplacementOptions(BaseModel):
    primary_domain: str
    plans: list[ClientUpgradePlan]
    pending_order_id: int | None
    rejected_order_id: int | None


class ClientUpgradeOptions(BaseModel):
    accounts: list[ClientAccountUpgrade]
    replacement: ClientReplacementOptions | None


def _plan_view(plan: Plan, secret: str) -> ClientUpgradePlan:
    snapshot = plans.PlanSnapshot.model_validate(plan)
    return ClientUpgradePlan(
        **snapshot.model_dump(exclude={"id"}),
        plan_revision=snapshot.signup_revision(secret),
    )


@router.get("/upgrade-options")
def upgrade_options(request: Request, user: Client, db: Db) -> ClientUpgradeOptions:
    secret = get_settings(request).secret_key.get_secret_value()
    accounts = [
        ClientAccountUpgrade(
            account_id=account.id,
            username=account.username,
            current_plan_name=current.name,
            provisioned_disk_mb=account.provisioned_disk_mb,
            plans=[_plan_view(plan, secret) for plan in available],
            pending_order_id=pending.id if pending is not None else None,
        )
        for account, current, available, pending in orders.upgrade_options(db, user)
    ]
    replacement = orders.replacement_options(db, user)
    if replacement is None:
        return ClientUpgradeOptions(accounts=accounts, replacement=None)
    latest, available = replacement
    awaiting_provisioning = latest.status in ("pending", "approved")
    return ClientUpgradeOptions(
        accounts=accounts,
        replacement=ClientReplacementOptions(
            primary_domain=latest.primary_domain,
            plans=[_plan_view(plan, secret) for plan in available],
            pending_order_id=latest.id if awaiting_provisioning else None,
            rejected_order_id=None if awaiting_provisioning else latest.id,
        ),
    )


@router.post("/orders/upgrade", status_code=201, responses={402: LICENSE_RESTRICTED})
def request_upgrade(
    data: ClientUpgradeOrderCreate, request: Request, user: Client, db: Db
) -> ClientOrderReceipt:
    with order_errors():
        order = orders.request_upgrade(
            db,
            get_settings(request),
            user,
            account_id=data.account_id,
            slug=data.plan_slug,
            revision=data.plan_revision,
            ip=client_ip(request),
            authorize=lambda: require_license_active(request),
        )
    return ClientOrderReceipt(id=order.id)


@router.post(
    "/orders/replacement",
    status_code=201,
    responses={
        402: LICENSE_RESTRICTED,
        409: {"description": "Primary domain is unavailable or the order changed."},
        429: {"description": "Too many replacement attempts. See Retry-After."},
    },
)
def request_replacement(
    data: ClientReplacementOrderCreate, request: Request, user: Client, db: Db
) -> ClientOrderReceipt:
    require_license_active(request)
    try:
        with order_errors(), site_errors():
            order = orders.request_replacement(
                db,
                get_settings(request),
                user,
                rejected_order_id=data.rejected_order_id,
                slug=data.plan_slug,
                revision=data.plan_revision,
                domain=data.primary_domain,
                ip=client_ip(request),
            )
    except auth.RateLimited:
        raise too_many_attempts() from None
    return ClientOrderReceipt(id=order.id)
