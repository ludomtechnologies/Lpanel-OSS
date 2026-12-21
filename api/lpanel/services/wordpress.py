import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Literal, cast

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, Job, Plan, Site, WordPressUpdateRule
from lpanel.services import client_budgets, runtime, sites
from lpanel.services.audit import audit
from lpanel.services.jobs import JobOutcome, enqueue
from lpanel.services.quick_apps import owned_site

UPDATE = "appinstall.update"
SET_SCHEDULE = "appinstall.set_schedule"
MANAGE = "wordpress.manage"
CoreAutoUpdateMode = Literal["off", "minor", "all"]
logger = logging.getLogger(__name__)
UPDATE_INTERVAL = timedelta(days=1)
RECOVERY_PENDING = "WordPress update recovery is pending."


class WordPressExtensionView(BaseModel):
    name: str
    status: str
    version: str
    update_version: str
    auto_update: Literal["on", "off"]
    scheduled: bool = False


class WordPressInventory(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    ready: bool
    native_updates: Literal["on", "off"] | None
    core_auto_updates: CoreAutoUpdateMode = "off"
    object_cache: Literal[
        "unavailable", "disabled", "enabled", "occupied", "needs_reconnect"
    ] = "unavailable"
    plugins: list[WordPressExtensionView]
    themes: list[WordPressExtensionView]


async def _inspect(
    agent: AgentClient, identity: dict[str, JsonValue], installation_id: str
) -> WordPressInventory:
    result = await agent.call(
        "wordpress.inspect", {"site_id": identity, "installation_id": installation_id}
    )
    try:
        return WordPressInventory.model_validate(result)
    except ValidationError:
        raise AgentProtocolError("Invalid WordPress management information.") from None


async def inspect(
    db: Session,
    agent: AgentClient,
    site_id: int,
    user_id: int,
    installation_id: str,
    budget: client_budgets.ReadBudget,
) -> WordPressInventory | None:
    with db.begin():
        target = owned_site(db, site_id, user_id)
        if target is None or target[1].status != "active":
            return None
        site, account = target
        budget.reserve(account.id)
        identity: dict[str, JsonValue] = {
            "user": account.username,
            "domain": site.domain,
        }
        rules = {
            (rule.kind, rule.slug): rule.mode
            for rule in db.scalars(
                select(WordPressUpdateRule).where(
                    WordPressUpdateRule.site_id == site.id,
                    WordPressUpdateRule.installation_id == installation_id,
                )
            )
        }
    inventory = await _inspect(agent, identity, installation_id)
    inventory.core_auto_updates = cast(
        CoreAutoUpdateMode, rules.get(("core", ""), "off")
    )
    for kind, extensions in (
        ("plugin", inventory.plugins),
        ("theme", inventory.themes),
    ):
        for item in extensions:
            item.scheduled = (kind, item.name) in rules
    return inventory


class QueueLimitReached(Exception):
    """The client already has an outstanding job of this kind."""


def queue(
    db: Session,
    site_id: int,
    user_id: int,
    ip: str,
    kind: str,
    params: dict[str, object],
    *,
    active: bool = False,
    require_active_license: Callable[[], None] | None = None,
) -> Job | None:
    with db.begin():
        # Acquire the write lock before reading ownership so queue polling
        # cannot make SQLite reject a read-to-write transaction upgrade.
        db.connection(execution_options={"sqlite_begin_immediate": True})
        owner = (
            select(Account.id)
            .join(Site, Site.account_id == Account.id)
            .where(Site.id == site_id, Account.owner_user_id == user_id)
        )
        if active:
            owner = owner.where(Account.status == "active")
        account_id = db.scalar(owner)
        if account_id is None:
            return None
        change = params.get("change")
        if isinstance(change, dict) and change.get("action") == "object_cache_enable":
            _require_redis_allowed(db, account_id)
        client_budgets.reserve(db, account_id, "wordpress_manage")

        outstanding = (
            select(Job)
            .join(Account, Account.id == Job.account_id)
            .where(
                Account.owner_user_id == user_id,
                Job.kind == kind,
                Job.status.in_(("queued", "running")),
            )
        )
        selector = "installation_id" if kind == MANAGE else "path"
        same_target = outstanding.where(
            Job.account_id == account_id,
            Job.params["site_id"].as_integer() == site_id,
            Job.params[selector].as_string() == params[selector],
        )
        if kind == SET_SCHEDULE:
            same_target = same_target.where(
                Job.params["schedule"].as_string() == params["schedule"]
            )
        elif kind == UPDATE:
            app = Job.params["app"].as_string()
            recipe = params.get("app")
            same_target = same_target.where(
                app.is_(None) if recipe is None else app == recipe
            )
        duplicate = db.scalar(same_target.order_by(Job.id).limit(1))
        if duplicate is not None and (
            kind != MANAGE or duplicate.params.get("change") == params["change"]
        ):
            return duplicate
        if db.scalar(outstanding.with_only_columns(Job.id).limit(1)) is not None:
            raise QueueLimitReached

        if require_active_license is not None:
            require_active_license()
        return enqueue(
            db,
            kind,
            {"site_id": site_id, "owner_user_id": user_id, "client_ip": ip, **params},
            account_id=account_id,
            user_id=user_id,
            ip=ip,
            audit_details={"kind": kind, "site_id": site_id, **params},
        )


def _require_redis_allowed(db: Session, account_id: int) -> None:
    plan = db.scalar(
        select(Plan)
        .join(Account, Account.plan_id == Plan.id)
        .where(Account.id == account_id)
    )
    if plan is None or not plan.allow_redis or not runtime.redis_enabled(db):
        raise sites.SiteConflict(
            "Redis provisioning is disabled for this hosting account."
        )


def _site_identity(
    engine: Engine, job: Job, *, active: bool = True, require_redis: bool = False
) -> dict[str, JsonValue]:
    query = (
        select(Account.username, Site.domain)
        .join(Site, Site.account_id == Account.id)
        .where(
            Site.id == job.params["site_id"],
            Account.id == job.account_id,
            Account.owner_user_id == job.params["owner_user_id"],
        )
    )
    if active:
        query = query.where(Account.status == "active")
    with Session(engine) as db:
        row = db.execute(query).one_or_none()
        if row is not None and require_redis and job.account_id is not None:
            _require_redis_allowed(db, job.account_id)
    if row is None:
        raise ValueError("Managed app job site is no longer available.")
    return {"user": row.username, "domain": row.domain}


async def run_job(
    engine: Engine,
    agent: AgentClient,
    job: Job,
    *,
    require_active_license: Callable[[], None] | None = None,
) -> dict[str, object] | JobOutcome:
    selector = "installation_id" if job.kind == MANAGE else "path"
    target = job.params.get(selector)
    if not isinstance(target, str):
        raise TypeError("Invalid managed app job target.")
    change = job.params.get("change") if job.kind == MANAGE else None
    enable_redis = (
        isinstance(change, dict) and change.get("action") == "object_cache_enable"
    )
    try:
        identity = await asyncio.to_thread(
            _site_identity, engine, job, require_redis=enable_redis
        )
    except sites.SiteConflict as error:
        return JobOutcome(error=str(error))
    params: dict[str, JsonValue] = {"site_id": identity, selector: target}
    object_cache = False
    if job.kind == SET_SCHEDULE:
        schedule = job.params["schedule"]
        if schedule is not None and schedule not in ("daily", "weekly"):
            raise ValueError("Invalid WordPress update schedule.")
        params["schedule"] = schedule if isinstance(schedule, str) else None
    elif job.kind == UPDATE:
        app = job.params.get("app", "wordpress")
        if app not in ("wordpress", "joomla", "laravel"):
            raise ValueError("Invalid managed app update recipe.")
        params["app"] = app
    elif job.kind == MANAGE:
        if not isinstance(change, dict):
            raise ValueError("Invalid WordPress management action.")
        action = change.get("action")
        object_cache = action in (
            "object_cache_enable",
            "object_cache_disable",
            "object_cache_flush",
        )
        if (
            action in ("prepare", "install", "object_cache_enable")
            and require_active_license
        ):
            await asyncio.to_thread(require_active_license)
        if change.get("action") in ("core_auto_updates", "auto_updates"):
            return await _save_rule(agent, job, params["site_id"], target, change)
        if job.params.get("scheduled"):
            if not await asyncio.to_thread(_still_enabled, engine, job, target, change):
                return {"changed": False}
            try:
                inventory = await _inspect(
                    agent, cast(dict[str, JsonValue], params["site_id"]), target
                )
            except AgentError as error:
                return JobOutcome(error=error.message)
            if inventory.native_updates != "off":
                return JobOutcome(
                    error="Disable WordPress native automatic updates first."
                )
        params["change"] = change
        params["operation_id"] = job.id
    try:
        result = await agent.call(job.kind, params)
    except AgentError as error:
        return JobOutcome(
            error=error.message,
            reconcile=(
                job.kind == MANAGE
                and not object_cache
                and not error.before_dispatch
                and (
                    error.code in ("connection", "timeout", "internal", "protocol")
                    or error.message == RECOVERY_PENDING
                )
            ),
        )
    if not isinstance(result, dict):
        raise TypeError("Invalid managed app job response.")
    return dict(result)


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


async def _save_rule(
    agent: AgentClient,
    job: Job,
    identity: JsonValue,
    installation_id: str,
    change: dict[str, JsonValue],
) -> JobOutcome:
    assert isinstance(identity, dict)
    core = change["action"] == "core_auto_updates"
    kind = "core" if core else str(change["kind"])
    slug = "" if core else str(change["slug"])
    mode = str(change["mode"]) if core else ("all" if change["enabled"] else "off")
    try:
        inventory = await _inspect(agent, identity, installation_id)
    except AgentError as error:
        return JobOutcome(error=error.message)
    if mode != "off":
        if not inventory.ready:
            return JobOutcome(error="Set up WP-CLI before scheduling updates.")
        if inventory.native_updates != "off":
            return JobOutcome(error="Disable WordPress native automatic updates first.")
        items = inventory.plugins if kind == "plugin" else inventory.themes
        if not core and not any(item.name == slug for item in items):
            return JobOutcome(error="The WordPress extension is no longer installed.")

    site_id, user_id, ip = (
        job.params.get("site_id"),
        job.params.get("owner_user_id"),
        job.params.get("client_ip"),
    )
    if not isinstance(site_id, int) or not isinstance(user_id, int):
        return JobOutcome(error="Invalid WordPress update settings target.")

    def persist(db: Session) -> bool:
        target = owned_site(db, site_id, user_id)
        if (
            target is None
            or target[1].id != job.account_id
            or target[1].status != "active"
        ):
            return False
        key = (target[0].id, installation_id, kind, slug)
        rule = db.get(WordPressUpdateRule, key)
        if mode == "off":
            if rule is not None:
                db.delete(rule)
        elif rule is None:
            db.add(
                WordPressUpdateRule(
                    site_id=target[0].id,
                    installation_id=installation_id,
                    kind=kind,
                    slug=slug,
                    mode=mode,
                    next_run_at=_now() + UPDATE_INTERVAL,
                )
            )
        else:
            rule.mode = mode
        audit(
            db,
            "wordpress.auto_updates",
            str(target[0].id),
            user_id=user_id,
            ip=ip if isinstance(ip, str) else None,
            details={
                "installation_id": installation_id,
                "kind": kind,
                "slug": slug,
                "mode": mode,
            },
        )
        return True

    return JobOutcome(result={"changed": True}, persist=persist)


def _still_enabled(
    engine: Engine, job: Job, installation_id: str, change: dict[str, JsonValue]
) -> bool:
    core = change["action"] == "update_core"
    kind = "core" if core else str(change["kind"])
    slug = "" if core else str(change["slug"])
    mode = "minor" if change.get("minor_only") else "all"
    with Session(engine) as db:
        rule = db.get(
            WordPressUpdateRule, (job.params["site_id"], installation_id, kind, slug)
        )
        return rule is not None and rule.mode == mode


def schedule_due(engine: Engine, now: datetime) -> None:
    with Session(engine) as db, write_transaction(db):
        due = db.execute(
            select(WordPressUpdateRule, Account)
            .join(Site, Site.id == WordPressUpdateRule.site_id)
            .join(Account, Account.id == Site.account_id)
            .where(
                Account.status == "active",
                WordPressUpdateRule.next_run_at <= now,
                ~select(Job.id)
                .where(
                    Job.account_id == Account.id,
                    Job.kind == MANAGE,
                    Job.status.in_(("queued", "running")),
                )
                .exists(),
            )
            .order_by(WordPressUpdateRule.next_run_at, WordPressUpdateRule.site_id)
            .limit(50)
        ).all()
        scheduled: set[int] = set()
        for rule, account in due:
            if account.id in scheduled:
                continue
            change: dict[str, str | bool] = (
                {"action": "update_core", "minor_only": rule.mode == "minor"}
                if rule.kind == "core"
                else {"action": "update", "kind": rule.kind, "slug": rule.slug}
            )
            enqueue(
                db,
                MANAGE,
                {
                    "site_id": rule.site_id,
                    "owner_user_id": account.owner_user_id,
                    "installation_id": rule.installation_id,
                    "change": change,
                    "scheduled": True,
                },
                account_id=account.id,
                audit_details={
                    "site_id": rule.site_id,
                    "installation_id": rule.installation_id,
                    "change": change,
                    "scheduled": True,
                },
            )
            rule.next_run_at = now + UPDATE_INTERVAL
            scheduled.add(account.id)


async def run_schedule(engine: Engine, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(schedule_due, engine, _now())
        except SQLAlchemyError as error:
            logger.warning(
                "WordPress scheduler could not queue updates (%s)", type(error).__name__
            )
        try:
            await asyncio.wait_for(stop.wait(), timeout=60)
        except TimeoutError:
            pass


async def recover(engine: Engine, agent: AgentClient, job: Job) -> JobOutcome | None:
    try:
        identity = await asyncio.to_thread(_site_identity, engine, job, active=False)
        result = await agent.call(
            "wordpress.status", {"site_id": identity, "operation_id": job.id}
        )
    except AgentError as error:
        if error.code in ("connection", "timeout"):
            return None
        return JobOutcome(error=job.error or error.message)
    except (KeyError, ValueError):
        return JobOutcome(error="WordPress update site is no longer available.")
    if isinstance(result, dict):
        if result.get("state") == "pending":
            return None
        if result.get("state") == "committed":
            return JobOutcome(result={"changed": True})
        if result.get("state") == "rolled_back":
            return JobOutcome(
                error=(
                    job.error
                    if job.error and job.error != RECOVERY_PENDING
                    else "The interrupted WordPress update was rolled back."
                )
            )
    return JobOutcome(
        error=job.error or "WordPress did not confirm the interrupted update."
    )
