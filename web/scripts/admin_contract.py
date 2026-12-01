"""FastAPI schema for the planned routes consumed by the web apps.

Used by gen:api only. Once a live route is implemented, its OpenAPI operation
takes precedence and the corresponding declaration can be removed here.
"""

import json
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, FastAPI, Header, Path
from pydantic import BaseModel, Field, SecretStr

from lpanel.main import create_app
from lpanel.routers.auth import UserView

router = APIRouter(prefix="/api/admin")
client = APIRouter(prefix="/api/client")
public = APIRouter(prefix="/api/public")
Id = Annotated[int, Path(ge=1, le=2**53 - 1)]


class Capacity(BaseModel):
    total_bytes: int
    available_bytes: int


class ServiceRecoveryError(BaseModel):
    service: str
    message: str


class SystemHealth(BaseModel):
    status: str
    recovery_errors: list[ServiceRecoveryError]


class SystemInfo(BaseModel):
    distro: str | None
    kernel: str | None
    uptime_seconds: float | None
    load: list[float] | None
    memory: Capacity | None
    disk: Capacity | None
    php_versions: list[str] | None
    version: str | None
    health: SystemHealth


class ServiceStatus(BaseModel):
    service: str
    status: str


class UpdateStatus(BaseModel):
    current: str
    latest: str | None
    channel: str
    state: str
    message: str
    auto_update: bool
    checked_at: datetime | None


class UpdateCheck(BaseModel):
    exit_code: int


class UpdateStart(BaseModel):
    started: bool


class OrderView(BaseModel):
    id: int
    user_id: int
    plan_id: int
    primary_domain: str
    status: Literal["pending", "approved", "rejected", "provisioned", "failed"]
    admin_note: str | None
    created_at: datetime


class OrderDecision(BaseModel):
    admin_note: str | None = None


class QueuedJob(BaseModel):
    job_id: str


class PublicPlan(BaseModel):
    name: str
    slug: str
    description: str
    price_cents: int
    currency: str
    period: Literal["monthly", "yearly"]
    disk_mb: int
    bandwidth_gb: int
    max_sites: int
    max_databases: int
    features: list[str]


class PlanInput(PublicPlan):
    is_public: bool


class PlanView(PlanInput):
    id: int
    sort_order: int


class PlanOrder(BaseModel):
    ids: list[int]


class PublicSite(BaseModel):
    brand_name: str
    logo_url: str | None
    panel_url: str | None
    signups_open: bool = False
    csrf_token: str | None = None


class SignupRequest(BaseModel):
    name: str = Field(min_length=1)
    email: str = Field(min_length=1, max_length=254)
    password: SecretStr = Field(min_length=1, max_length=1024)
    plan_slug: str
    primary_domain: str = Field(min_length=1)
    honeypot: str = ""


@public.get("/site", response_model=PublicSite)
def public_site() -> None:
    raise NotImplementedError


@public.get("/plans", response_model=list[PublicPlan])
def public_plans() -> None:
    raise NotImplementedError


@public.get("/plans/{slug}", response_model=PublicPlan)
def public_plan(slug: str) -> None:
    raise NotImplementedError


@public.post("/signup", status_code=202)
def signup(
    body: SignupRequest, csrf_token: Annotated[str, Header(alias="X-CSRF-Token")]
) -> None:
    raise NotImplementedError


class AccountView(BaseModel):
    id: int
    owner_user_id: int
    plan_id: int
    username: str
    status: Literal["active", "suspended"]


class SiteEdit(BaseModel):
    php_version: str
    aliases: list[str]


class SiteView(SiteEdit):
    id: int
    account_id: int
    domain: str
    ssl_enabled: bool
    certificate_expires_at: datetime | None


class DatabaseView(BaseModel):
    id: int
    account_id: int
    name: str
    db_user: str


class DatabaseCreate(BaseModel):
    account_id: int
    name: str
    db_user: str


class DatabaseCredential(BaseModel):
    password: str


class ClientPlanLimits(BaseModel):
    slug: str
    name: str
    disk_mb: int
    bandwidth_gb: int
    max_sites: int
    max_databases: int


class ClientAccountView(BaseModel):
    id: int
    username: str
    status: Literal["active", "suspended"]
    plan: ClientPlanLimits
    site_count: int
    database_count: int
    disk_used_mb: float | None = None
    bandwidth_used_gb: float | None = None


class ClientSiteCreate(BaseModel):
    account_id: int
    domain: str


class ClientProfileEdit(BaseModel):
    name: str


class ClientPasswordChange(BaseModel):
    current_password: SecretStr = Field(min_length=1, max_length=1024)
    new_password: SecretStr = Field(min_length=1, max_length=1024)


class ClientUpgradePlan(ClientPlanLimits):
    price_cents: int
    currency: str
    period: Literal["monthly", "yearly"]


class ClientUpgradeOrderCreate(BaseModel):
    account_id: int
    plan_slug: str


class ClientUpgradeOrder(BaseModel):
    id: int


class ClientUpgradeOptions(BaseModel):
    account_id: int
    plans: list[ClientUpgradePlan]


@client.get("/accounts", response_model=list[ClientAccountView])
@client.get("/sites", response_model=list[SiteView])
@client.get("/databases", response_model=list[DatabaseView])
def client_collection() -> None:
    raise NotImplementedError


@client.post("/sites", response_model=SiteView, status_code=201)
def create_client_site(body: ClientSiteCreate) -> None:
    raise NotImplementedError


@client.delete("/sites/{id}", status_code=204)
@client.delete("/databases/{id}", status_code=204)
@client.post("/sites/{id}/ssl", response_model=QueuedJob, status_code=202)
def client_site_or_database(id: Id) -> None:
    raise NotImplementedError


@client.post("/databases", response_model=DatabaseCredential, status_code=201)
def create_client_database(body: DatabaseCreate) -> None:
    raise NotImplementedError


@client.patch("/profile", response_model=UserView)
def edit_client_profile(body: ClientProfileEdit) -> None:
    raise NotImplementedError


@client.post("/profile/password", status_code=204)
def change_client_password(body: ClientPasswordChange) -> None:
    raise NotImplementedError


@client.get("/upgrade-options", response_model=list[ClientUpgradeOptions])
def client_upgrade_options() -> None:
    raise NotImplementedError


@client.post("/orders/upgrade", response_model=ClientUpgradeOrder, status_code=201)
def create_client_upgrade_order(body: ClientUpgradeOrderCreate) -> None:
    raise NotImplementedError


@router.get("/system", response_model=SystemInfo)
@router.get("/system/services", response_model=list[ServiceStatus])
@router.get("/updates", response_model=UpdateStatus)
@router.post("/updates/check", response_model=UpdateCheck)
@router.post("/updates/apply", response_model=UpdateStart)
@router.get("/orders", response_model=list[OrderView])
@router.get("/plans", response_model=list[PlanView])
@router.get("/accounts", response_model=list[AccountView])
@router.get("/sites", response_model=list[SiteView])
@router.get("/databases", response_model=list[DatabaseView])
def collection() -> None:
    raise NotImplementedError


@router.post("/orders/{id}/approve", response_model=QueuedJob, status_code=202)
@router.post("/orders/{id}/reject", status_code=204)
def decide(id: Id, body: OrderDecision) -> None:
    raise NotImplementedError


@router.post("/plans", response_model=PlanView, status_code=201)
def create_plan(body: PlanInput) -> None:
    raise NotImplementedError


@router.put("/plans/order", status_code=204)
def reorder_plans(body: PlanOrder) -> None:
    raise NotImplementedError


@router.patch("/plans/{id}", response_model=PlanView)
def update_plan(id: Id, body: PlanInput) -> None:
    raise NotImplementedError


@router.delete("/plans/{id}", status_code=204)
@router.delete("/databases/{id}", status_code=204)
def delete(id: Id) -> None:
    raise NotImplementedError


@router.patch("/sites/{id}", response_model=SiteView)
def update_site(id: Id, body: SiteEdit) -> None:
    raise NotImplementedError


@router.post("/sites/{id}/ssl", response_model=QueuedJob, status_code=202)
@router.post("/databases/{id}/reset-password", response_model=DatabaseCredential)
def enqueue_or_reset(id: Id) -> None:
    raise NotImplementedError


@router.post("/databases", response_model=DatabaseCredential, status_code=201)
def create_database(body: DatabaseCreate) -> None:
    raise NotImplementedError


if __name__ == "__main__":
    preview = FastAPI()
    preview.include_router(router)
    preview.include_router(client)
    preview.include_router(public)
    schema = preview.openapi()
    live = create_app().openapi()
    for path, methods in live["paths"].items():
        schema["paths"].setdefault(path, {}).update(methods)
    schema["components"]["schemas"].update(live["components"]["schemas"])
    print(
        json.dumps(
            {**live, "paths": schema["paths"], "components": schema["components"]}
        )
    )
