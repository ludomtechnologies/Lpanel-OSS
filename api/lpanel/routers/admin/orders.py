from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from lpanel.models import Order, User
from lpanel.routers.admin.pagination import PAGE_SIZE, BeforeId, Page, page
from lpanel.routers.admin.sites import site_errors
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_admin,
    require_license_active,
)
from lpanel.services import billing, orders, plans

router = APIRouter(prefix="/orders")
Admin = Annotated[User, Depends(require_admin)]
OrderId = Annotated[int, Path(ge=1, le=2**53 - 1)]
NEXT_CURSOR_HEADER = "X-Next-Before-Id"


class OrderView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    plan_id: int | None
    plan_snapshot: plans.PlanSnapshot
    primary_domain: str
    upgrade_account_id: int | None = None
    revision: int
    confirmed_at: datetime | None
    status: Literal["pending", "approved", "rejected", "provisioned", "failed"]
    admin_note: str | None
    provision_error: str | None = None
    retry_mode: Literal["edit", "resume"] | None = None
    billing_status: billing.InvoiceStatus | None = None
    created_at: datetime


class OrderDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(strict=True, ge=1, le=2**53 - 1)
    admin_note: str | None = Field(default=None, max_length=4096)


class OrderApproval(OrderDecision):
    primary_domain: str | None = Field(default=None, min_length=1, max_length=253)


class OrderProvisionJob(BaseModel):
    job_id: str


@contextmanager
def order_errors() -> Iterator[None]:
    try:
        yield
    except orders.OrderNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except orders.OrderConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except orders.OrderForbidden as exc:
        raise HTTPException(403, str(exc)) from None


@router.get(
    "",
    responses={
        200: {
            "headers": {
                header: {
                    "description": "Pass this value as before_id to get the next page.",
                    "schema": {"type": "string"},
                }
                for header in (NEXT_CURSOR_HEADER, "X-Next-Cursor")
            }
        }
    },
)
def list_orders(
    db: Db,
    response: Response,
    before_id: BeforeId | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = PAGE_SIZE,
    pagination: Literal["headers", "body"] = "headers",
) -> list[OrderView] | Page[OrderView]:
    def order_view(order: Order) -> OrderView:
        view = OrderView.model_validate(order)
        view.retry_mode = orders.failed_retry_mode(db, order)
        invoice = billing.order_invoice(db, order)
        if invoice is not None:
            view.billing_status = billing.status(invoice)
        return view

    result = page(db, select(Order), Order.id, before_id, order_view, limit=limit)
    if result.next_before_id is not None:
        response.headers[NEXT_CURSOR_HEADER] = result.next_before_id
        response.headers["X-Next-Cursor"] = result.next_before_id
    return result if pagination == "body" else result.items


@router.post(
    "/{id}/approve",
    status_code=202,
    responses={
        402: {"model": LicenseRestrictionResponse},
        409: {"description": "Order changed or is ineligible for approval"},
    },
)
def approve_order(
    id: OrderId,
    data: OrderApproval,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> OrderProvisionJob:
    with order_errors(), site_errors():
        job = orders.approve(
            db,
            id,
            data.revision,
            data.admin_note,
            user.id,
            client_ip(request),
            settings=get_settings(request),
            agent=agent,
            database_path=database_path,
            primary_domain=data.primary_domain,
            authorize_provisioning=lambda: require_license_active(request),
        )
        return OrderProvisionJob(job_id=str(job.id))


@router.post(
    "/{id}/reject",
    status_code=204,
    responses={409: {"description": "Order changed or was already decided"}},
)
def reject_order(
    id: OrderId, data: OrderDecision, request: Request, user: Admin, db: Db
) -> Response:
    with order_errors():
        orders.reject(
            db, id, data.revision, data.admin_note, user.id, client_ip(request)
        )
    return Response(status_code=204)
