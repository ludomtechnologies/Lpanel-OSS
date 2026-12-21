from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import field_serializer

from lpanel.agent import AgentError
from lpanel.middleware import (
    PLAN_BODY_LIMIT,
    PLAN_ORDER_BODY_LIMIT,
    PLAN_REORDER_BODY_LIMIT,
)
from lpanel.models import Plan, User
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    require_admin,
    require_license_active,
)
from lpanel.routers.plans import PublicPlanView
from lpanel.services import accounts, hosted_config, php_policy, plans, resellers

router = APIRouter(prefix="/plans")
PlanId = Annotated[int, Path(ge=1, le=2**63 - 1)]
AdminUser = Annotated[User, Depends(require_admin)]
ORDER_REVISION_HEADER = "X-Plan-Order-Revision"
ORDER_REVISION_RESPONSE = {
    "headers": {ORDER_REVISION_HEADER: {"schema": {"type": "string"}}}
}


class AdminPlanView(PublicPlanView):
    id: int
    reseller_id: int | None
    max_db_user_connections: int
    allow_remote_mysql: bool
    max_remote_mysql_sources: int
    max_cron_jobs: int
    max_domain_attachments: int
    inode_limit: int | None
    dedicated_ips: int
    mail_quota_mb: int | None
    is_public: bool
    sort_order: int
    created_at: datetime
    laravel_limits: plans.LaravelLimits | None
    runtime_limits: plans.RuntimeLimits | None = None
    resource_limits: plans.AccountResourceLimits | None = None
    allow_node: bool = True
    allow_python: bool = True
    allow_redis: bool = True
    ssh_enabled: bool
    php_allowed_versions: list[str] | None = None
    php_default_version: php_policy.PhpVersion | None = None
    revision: int

    @field_serializer("id", when_used="json")
    def serialize_id(self, value: int) -> int | str:
        return value if value <= plans.MAX_SAFE_INTEGER else str(value)


@router.get(
    "", dependencies=[Depends(require_admin)], responses={200: ORDER_REVISION_RESPONSE}
)
def list_plans(db: Db, response: Response) -> list[AdminPlanView]:
    rows = plans.list_plans(db)
    response.headers[ORDER_REVISION_HEADER] = plans.order_revision(rows)
    return [AdminPlanView.model_validate(plan) for plan in rows]


@router.put(
    "/order",
    max_body_size=PLAN_ORDER_BODY_LIMIT,
    responses={200: ORDER_REVISION_RESPONSE},
)
def reorder_plans(
    data: plans.PlanOrder, request: Request, db: Db, user: AdminUser, response: Response
) -> list[AdminPlanView]:
    try:
        rows = plans.reorder_plans(db, data, user.id, client_ip(request))
    except plans.PlanConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    response.headers[ORDER_REVISION_HEADER] = plans.order_revision(rows)
    return [AdminPlanView.model_validate(plan) for plan in rows]


@router.put("/reorder", status_code=204, max_body_size=PLAN_REORDER_BODY_LIMIT)
def reorder_plans_by_ids(
    data: plans.PlanReorder, request: Request, db: Db, user: AdminUser
) -> None:
    try:
        plans.reorder_plans(db, data, user.id, client_ip(request))
    except plans.PlanConflict as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/{id}", dependencies=[Depends(require_admin)])
def get_plan(id: PlanId, db: Db) -> AdminPlanView:
    plan = db.get(Plan, id)
    if plan is None:
        raise HTTPException(404, "Plan not found.")
    return AdminPlanView.model_validate(plan)


@router.post(
    "",
    status_code=201,
    max_body_size=PLAN_BODY_LIMIT,
    dependencies=[Depends(require_license_active)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def create_plan(
    data: plans.PlanCreate, request: Request, db: Db, user: AdminUser, agent: Agent
) -> AdminPlanView:
    try:
        plan = plans.create_plan(db, data, user.id, client_ip(request), agent=agent)
    except plans.PlanConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except AgentError as exc:
        raise HTTPException(502, str(exc)) from exc
    return AdminPlanView.model_validate(plan)


@router.patch(
    "/{id}",
    max_body_size=PLAN_BODY_LIMIT,
    responses={
        409: {"description": "The slug conflicts or the plan revision is stale."}
    },
)
def update_plan(
    id: PlanId,
    data: plans.PlanUpdate,
    request: Request,
    db: Db,
    user: AdminUser,
    agent: Agent,
    database_path: DatabasePath,
) -> AdminPlanView:
    try:
        plan = plans.update_plan(
            db,
            id,
            data,
            user.id,
            client_ip(request),
            agent=agent,
            database_path=database_path,
        )
    except (
        plans.PlanConflict,
        accounts.AccountConflict,
        hosted_config.HostedConfigConflict,
        resellers.ResellerConflict,
    ) as exc:
        raise HTTPException(409, str(exc)) from exc
    except AgentError as exc:
        raise HTTPException(502, str(exc)) from exc
    if plan is None:
        raise HTTPException(404, "Plan not found.")
    return AdminPlanView.model_validate(plan)


@router.delete("/{id}", status_code=204)
def delete_plan(id: PlanId, request: Request, db: Db, user: AdminUser) -> None:
    try:
        deleted = plans.delete_plan(db, id, user.id, client_ip(request))
    except plans.PlanConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    if not deleted:
        raise HTTPException(404, "Plan not found.")
