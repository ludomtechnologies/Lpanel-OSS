"""FastAPI schema for the planned routes consumed by the web apps.

Used by gen:api only. Once a live route is implemented, its OpenAPI operation
takes precedence and the corresponding declaration can be removed here.
"""

import json
from typing import Annotated, Literal

from fastapi import APIRouter, FastAPI, Path
from pydantic import BaseModel

from lpanel.main import create_app
from lpanel.routers.client.resources import ClientPlanLimits

router = APIRouter(prefix="/api/admin")
client = APIRouter(prefix="/api/client")
public = APIRouter(prefix="/api/public")
Id = Annotated[int, Path(ge=1, le=2**53 - 1)]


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


@public.get("/site", response_model=PublicSite)
def public_site() -> None:
    raise NotImplementedError


@public.get("/plans", response_model=list[PublicPlan])
def public_plans() -> None:
    raise NotImplementedError


@public.get("/plans/{slug}", response_model=PublicPlan)
def public_plan(slug: str) -> None:
    raise NotImplementedError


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


@client.get("/upgrade-options", response_model=list[ClientUpgradeOptions])
def client_upgrade_options() -> None:
    raise NotImplementedError


@client.post("/orders/upgrade", response_model=ClientUpgradeOrder, status_code=201)
def create_client_upgrade_order(body: ClientUpgradeOrderCreate) -> None:
    raise NotImplementedError


@router.get("/plans", response_model=list[PlanView])
def collection() -> None:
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
def delete(id: Id) -> None:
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
