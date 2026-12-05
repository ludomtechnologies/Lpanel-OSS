import asyncio
from dataclasses import dataclass
from pathlib import Path
from time import monotonic_ns
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    TypeAdapter,
    ValidationError,
)
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Plan, Setting
from lpanel.services import accounts, client_budgets, quick_apps, sites
from lpanel.services.audit import audit
from lpanel.services.plans import RuntimeLimits

REDIS_KEY = "redis_enabled"
DEFAULT_LIMITS = RuntimeLimits(memory_mb=256, cpu_percent=100, tasks_max=64)
STATUS_RESPONSE_TIMEOUT = 4.0
_ID_PATTERN = r"^[0-9a-f]{32}$"


class RuntimeVersion(BaseModel):
    kind: Literal["node", "python"]
    version: str


class RuntimeInventory(BaseModel):
    runtimes: list[RuntimeVersion]
    redis_available: bool


class RedisSetting(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    enabled: bool


class RedisSettings(RedisSetting):
    available: bool


class AppInput(RuntimeVersion):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: str = Field(pattern=r"^\d+\.\d+\.\d+$", max_length=24)
    path: str = Field(min_length=1, max_length=201)
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$", max_length=64)
    args: list[Annotated[str, StringConstraints(max_length=1024)]] = Field(
        min_length=1, max_length=32
    )
    env: dict[
        Annotated[str, StringConstraints(max_length=64)],
        Annotated[str, StringConstraints(max_length=4096)],
    ] = Field(default_factory=dict, max_length=32)


class AppView(RuntimeVersion):
    id: str = Field(pattern=_ID_PATTERN)
    path: str
    root: str
    status: Literal["running", "starting", "stopped", "failed"]


class AppControl(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    operation: Literal["start", "stop", "restart", "delete"]


class AppLogs(BaseModel):
    text: str


class RedisStatus(BaseModel):
    socket: str
    username: str
    memory_mb: int


class RedisConnection(RedisStatus):
    password: str


class SiteRuntime(BaseModel):
    apps: list[AppView]
    redis_enabled: bool
    redis: RedisConnection | RedisStatus | None


@dataclass(frozen=True)
class SiteOperation:
    site_id: int
    user_id: int
    action: str
    params: dict[str, JsonValue]
    ip: str | None = None


def _call[Result](
    agent: AgentClient,
    params: dict[str, JsonValue],
    result_type: TypeAdapter[Result],
    *,
    response_timeout: float | None = None,
) -> Result:
    result = asyncio.run(
        agent.call("runtime.manage", params, response_timeout=response_timeout)
    )
    try:
        return result_type.validate_python(result)
    except ValidationError:
        raise AgentProtocolError("Invalid hosted runtime response.") from None


def inventory(agent: AgentClient) -> RuntimeInventory:
    return _call(agent, {"action": "inventory"}, TypeAdapter(RuntimeInventory))


def redis_enabled(db: Session) -> bool:
    setting = db.get(Setting, REDIS_KEY)
    return setting is not None and setting.value is True


def redis_settings(db: Session, agent: AgentClient) -> RedisSettings:
    available = inventory(agent).redis_available
    with db.begin():
        return RedisSettings(enabled=redis_enabled(db), available=available)


def set_redis_settings(
    db: Session, agent: AgentClient, data: RedisSetting, user_id: int, ip: str
) -> RedisSettings:
    available = inventory(agent).redis_available
    if data.enabled and not available:
        raise sites.SiteConflict(
            "Install Redis on the panel server before enabling it."
        )
    with write_transaction(db):
        setting = db.get(Setting, REDIS_KEY)
        if setting is None:
            db.add(Setting(key=REDIS_KEY, value=data.enabled))
        else:
            setting.value = data.enabled
        audit(
            db,
            "runtime.redis_settings",
            "redis",
            user_id=user_id,
            ip=ip,
            details={"enabled": data.enabled},
        )
    return RedisSettings(enabled=data.enabled, available=available)


def _site_params(
    db: Session, site_id: int, user_id: int, *, active: bool
) -> tuple[dict[str, JsonValue], int, int]:
    target = quick_apps.owned_site(db, site_id, user_id)
    if target is None:
        raise sites.SiteNotFound("Site not found.")
    site, account = target
    accounts.require_available(account)
    if site.pending_operation is not None:
        raise sites.SiteConflict(
            "Retry or reconcile the site's pending operation first."
        )
    if active and account.status != "active":
        raise sites.SiteConflict("This hosting account is suspended.")
    return (
        {"user": account.username, "domain": site.domain},
        account.id,
        account.plan_id,
    )


def site_runtime(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    user_id: int,
    *,
    include_redis_password: bool,
) -> SiteRuntime:
    with db.begin():
        _, account_id, _ = _site_params(db, site_id, user_id, active=False)
    # Keep the username assigned to this account across both RPCs. The agent
    # coordinates its snapshot with config writes, including rebuilds.
    with accounts.lock_existing(db, database_path, account_id, owner_user_id=user_id):
        with write_transaction(db):
            params, current_account_id, _ = _site_params(
                db, site_id, user_id, active=False
            )
            if current_account_id != account_id:
                raise sites.SiteNotFound("Site not found.")
            client_budgets.reserve(db, account_id, "runtime_status")
            enabled = redis_enabled(db)
        apps = _call(
            agent,
            {**params, "action": "list"},
            TypeAdapter(list[AppView]),
            response_timeout=STATUS_RESPONSE_TIMEOUT,
        )
        redis_type: TypeAdapter[RedisStatus | None] = (
            TypeAdapter(RedisConnection | None)
            if include_redis_password
            else TypeAdapter(RedisStatus | None)
        )
        redis = _call(
            agent,
            {**params, "action": "cache_status"},
            redis_type,
            response_timeout=STATUS_RESPONSE_TIMEOUT,
        )
        return SiteRuntime(apps=apps, redis_enabled=enabled, redis=redis)


def app_logs(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    user_id: int,
    app_id: str,
) -> AppLogs:
    with sites.lock_site(db, database_path, site_id, owner_user_id=user_id):
        with db.begin():
            params, _, _ = _site_params(db, site_id, user_id, active=False)
        return _call(
            agent, {**params, "action": "logs", "id": app_id}, TypeAdapter(AppLogs)
        )


def mutate[Result](
    db: Session,
    agent: AgentClient,
    database_path: Path,
    operation: SiteOperation,
    result_type: TypeAdapter[Result],
) -> Result:
    action = operation.action
    with sites.lock_site(
        db, database_path, operation.site_id, owner_user_id=operation.user_id
    ):
        with write_transaction(db):
            active = action != "cache_disable" and operation.params.get(
                "operation"
            ) not in ("stop", "delete")
            params, account_id, plan_id = _site_params(
                db, operation.site_id, operation.user_id, active=active
            )
            params.update(operation.params)
            if action in {"create", "cache_enable"}:
                plan = db.get(Plan, plan_id)
                if plan is None:
                    raise sites.SiteConflict("Hosting plan is unavailable.")
                limits = (
                    RuntimeLimits.model_validate(plan.runtime_limits)
                    if plan.runtime_limits
                    else DEFAULT_LIMITS
                )
                if action == "create":
                    app = params["app"]
                    assert isinstance(app, dict)
                    app["limits"] = limits.model_dump(mode="json")
                else:
                    if not redis_enabled(db):
                        raise sites.SiteConflict("New Redis instances are disabled.")
                    params["limits"] = limits.model_dump(mode="json")
            client_budgets.reserve(db, account_id, "runtime")
            # Record the request before dispatch so a lost response still leaves an audit entry.
            details: dict[str, object] = {
                key: params[key] for key in ("id", "operation") if key in params
            }
            audit(
                db,
                f"runtime.{action}_requested",
                f"site:{operation.site_id}",
                user_id=operation.user_id,
                ip=operation.ip,
                details=details,
                dispatch=True,
            )
        cutoff = monotonic_ns() + 120_000_000_000
        result = _call(
            agent,
            {**params, "action": action, "dispatch_deadline_ns": cutoff},
            result_type,
        )
        with write_transaction(db):
            audit(
                db,
                f"runtime.{action}",
                f"site:{operation.site_id}",
                user_id=operation.user_id,
                ip=operation.ip,
                details=details,
            )
        return result
