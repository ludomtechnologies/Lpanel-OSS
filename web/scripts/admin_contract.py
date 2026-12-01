"""FastAPI schema for the M6 routes consumed by T8.2.

Used by gen:api only. Once a live route is implemented, its OpenAPI operation
takes precedence and the corresponding declaration can be removed here.
"""

import json
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, FastAPI, Path
from pydantic import BaseModel

from lpanel.main import create_app

router = APIRouter(prefix="/api/admin")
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


class PlanInput(BaseModel):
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
    is_public: bool


class PlanView(PlanInput):
    id: int
    sort_order: int


class PlanOrder(BaseModel):
    ids: list[int]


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
