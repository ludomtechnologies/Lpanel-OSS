"""FastAPI schema for the planned routes consumed by the web apps.

Used by gen:api only. Once a live route is implemented, its OpenAPI operation
takes precedence and the corresponding declaration can be removed here.
"""

import json
from typing import Literal

from fastapi import APIRouter, FastAPI
from pydantic import BaseModel

from lpanel.main import create_app
from lpanel.routers.client.resources import ClientPlanLimits

client = APIRouter(prefix="/api/client")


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


if __name__ == "__main__":
    live = create_app().openapi()
    for method, path in (
        ("get", "/api/admin/orders"),
        ("post", "/api/admin/orders/{id}/approve"),
        ("post", "/api/admin/orders/{id}/reject"),
    ):
        if method not in live["paths"].get(path, {}):
            raise SystemExit(f"Missing live OpenAPI operation: {method.upper()} {path}")

    preview = FastAPI()
    preview.include_router(client)
    schema = preview.openapi()
    for path, methods in live["paths"].items():
        schema["paths"].setdefault(path, {}).update(methods)
    schema["components"]["schemas"].update(live["components"]["schemas"])
    print(
        json.dumps(
            {**live, "paths": schema["paths"], "components": schema["components"]}
        )
    )
