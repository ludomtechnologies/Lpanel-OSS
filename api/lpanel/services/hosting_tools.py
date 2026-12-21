import re
from asyncio import run
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConflictError,
    AgentError,
    AgentProtocolError,
    AgentValidationError,
)
from lpanel.db import write_transaction
from lpanel.models import Account, Plan, Site, User
from lpanel.services import (
    accounts,
    client_budgets,
    hosted_config,
    orders,
    php_policy,
    sites,
)
from lpanel.services.audit import actor_key_id, audit

Revision = Annotated[int, Field(ge=0, le=2**53 - 1)]
SitePath = Annotated[str, Field(min_length=1, max_length=200)]
DIRECTORY_PATH = re.compile(r"/(?:[a-zA-Z0-9_~\-][a-zA-Z0-9._~\-]*(?:/|$))*")


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class PhpCronJob(Input):
    type: Literal["php"]
    php_version: str = Field(pattern=r"^[0-9]+\.[0-9]+$")
    script: str = Field(min_length=1, max_length=512)


class ScriptCronJob(Input):
    type: Literal["script"]
    path: str = Field(min_length=1, max_length=512)


class CronJob(Input):
    id: str = Field(pattern=r"^[0-9a-f]{32}$")
    schedule: str = Field(min_length=9, max_length=96)
    kind: Annotated[PhpCronJob | ScriptCronJob, Field(discriminator="type")]
    args: list[Annotated[str, Field(max_length=512)]] = Field(max_length=15)
    mail_output: bool


class CronSettings(Input):
    revision: Revision
    jobs: list[CronJob] = Field(max_length=20)


class CronStatus(Input):
    last_run: int | None
    missed_runs: int


class AgentCronSettings(CronSettings):
    stats: dict[str, CronStatus]
    legacy_jobs: int
    php_versions: list[str]


class CronSettingsView(AgentCronSettings):
    limit: int


class RedirectRule(Input):
    path: SitePath
    mode: Literal["exact", "prefix"]
    status: Literal[301, 302]
    target: str = Field(min_length=1, max_length=512)


class ErrorPageRule(Input):
    status: int = Field(ge=400, le=599)
    path: SitePath


class DirectoryRule(Input):
    path: SitePath
    username: str = Field(min_length=1, max_length=32)


class DirectoryChange(DirectoryRule):
    password: SecretStr | None = Field(default=None, min_length=12, max_length=72)


class SiteToolsView(Input):
    revision: Revision
    redirects: list[RedirectRule] = Field(max_length=10)
    errors: list[ErrorPageRule] = Field(max_length=10)
    protection: list[DirectoryRule] = Field(max_length=10)


class SiteToolsUpdate(Input):
    revision: Revision
    redirects: list[RedirectRule] = Field(max_length=10)
    errors: list[ErrorPageRule] = Field(max_length=10)
    protection: list[DirectoryChange] = Field(max_length=10)


class StoredDirectoryRule(DirectoryRule):
    hash: str = Field(repr=False)


class SiteToolsState(Input):
    revision: Revision
    redirects: list[RedirectRule] = Field(max_length=10)
    errors: list[ErrorPageRule] = Field(max_length=10)
    protection: list[StoredDirectoryRule] = Field(max_length=10, repr=False)
    denied: list[str] = Field(
        default_factory=list, max_length=10, exclude_if=lambda value: not value
    )
    import_hold: bool = Field(default=False, exclude_if=lambda value: not value)
    credential_generation: str | None = Field(default=None, pattern="^[0-9a-f]{32}$")

    def view(self) -> SiteToolsView:
        return SiteToolsView(
            revision=self.revision,
            redirects=self.redirects,
            errors=self.errors,
            protection=[
                DirectoryRule(path=entry.path, username=entry.username)
                for entry in self.protection
            ],
        )


def _response[Model: BaseModel](model: type[Model], value: JsonValue) -> Model:
    try:
        return model.model_validate(value)
    except ValidationError:
        raise AgentProtocolError(
            "Invalid hosting tools response from the agent."
        ) from None


def _account(db: Session, account_id: int, owner_id: int) -> tuple[Account, int]:
    row = db.execute(
        select(Account, Plan.max_cron_jobs)
        .join(Plan, Plan.id == Account.plan_id)
        .where(Account.id == account_id, Account.owner_user_id == owner_id)
    ).one_or_none()
    if row is None:
        raise accounts.AccountNotFound("Account not found.")
    account, limit = row
    accounts.require_available(account)
    return account, limit


def _site(db: Session, site_id: int, owner_id: int) -> tuple[Site, Account]:
    row = db.execute(
        select(Site, Account)
        .join(Account, Account.id == Site.account_id)
        .where(Site.id == site_id, Account.owner_user_id == owner_id)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None:
        raise sites.SiteNotFound("Site not found.")
    site, account = row
    accounts.require_available(account)
    if site.pending_operation is not None:
        raise sites.SiteConflict("Wait for the pending site operation to finish.")
    return site, account


def _require_active(account: Account) -> None:
    if account.status != "active":
        raise accounts.AccountConflict("Changes require an active hosting account.")


def _check_revision(current: int, updated: int) -> None:
    if current != updated:
        raise AgentConflictError("Settings have changed. Reload them and retry.")


def cron_settings(
    db: Session, agent: AgentClient, database_path: Path, account_id: int, user: User
) -> CronSettingsView:
    with accounts.lock_existing(db, database_path, account_id, owner_user_id=user.id):
        return _read_cron_settings(db, agent, account_id, user)


def _read_cron_settings(
    db: Session, agent: AgentClient, account_id: int, user: User
) -> CronSettingsView:
    with db.begin():
        account, limit = _account(db, account_id, user.id)
    data = _response(
        AgentCronSettings,
        run(agent.call("account.cron_jobs", {"user": account.username})),
    )
    with db.begin():
        plan = db.get_one(Plan, account.plan_id)
        data.php_versions = php_policy.for_plan(db, plan, data.php_versions)
    return CronSettingsView(**data.model_dump(), limit=limit)


def save_cron_settings(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    user: User,
    data: CronSettings,
    ip: str,
    require_license: Callable[[], None],
    *,
    actor_id: int | None = None,
) -> CronSettingsView:
    actor = user.id if actor_id is None else actor_id
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(db, database_path, account_id, owner_user_id=user.id),
    ):
        current = _read_cron_settings(db, agent, account_id, user)
        _check_revision(current.revision, data.revision)
        existing = {job.id: job for job in current.jobs}
        for job in data.jobs:
            if (
                isinstance(job.kind, PhpCronJob)
                and job.kind.php_version not in current.php_versions
                and job != existing.get(job.id)
            ):
                raise AgentValidationError(
                    "Choose an installed PHP version allowed on this plan."
                )
            path = (
                job.kind.path
                if isinstance(job.kind, ScriptCronJob)
                else job.kind.script
            )
            if any(part in {"", ".", ".."} for part in path.split("/")) or "\\" in path:
                raise AgentValidationError(
                    "Use a file path relative to the account home."
                )
        recipient = None
        if any(job.mail_output for job in data.jobs):
            try:
                if not user.email_verified_at or user.email is None:
                    raise ValueError
                recipient = orders.signup_email(user.email)
            except ValueError:
                raise AgentValidationError(
                    "Cron output requires a verified ASCII email address."
                ) from None
        creates = {job.id for job in data.jobs} - {job.id for job in current.jobs}
        if creates:
            require_license()
            if len(data.jobs) > current.limit:
                raise accounts.AccountConflict(
                    "This account has reached its cron job limit."
                )
        action = "account.cron_jobs.update"
        target = f"account:{account_id}"
        details: dict[str, object] = {
            "revision": data.revision,
            "job_count": len(data.jobs),
        }
        with write_transaction(db):
            account, limit = _account(db, account_id, user.id)
            _require_active(account)
            # Record the request before dispatch so an applied change remains auditable
            # if the process dies or the agent's reply is lost.
            audit(
                db,
                action,
                target,
                user_id=actor,
                ip=ip,
                details=details,
                dispatch=True,
            )
        params: dict[str, JsonValue] = {
            **data.model_dump(mode="json"),
            "user": account.username,
            "limit": limit,
            "recipient": recipient,
        }
        result = _apply(db, agent, "account.set_cron_jobs", params, AgentCronSettings)
        if actor_key_id(actor) is not None and result.revision != current.revision:
            with write_transaction(db):
                audit(db, action, target, user_id=actor, ip=ip, details=details)
        with db.begin():
            plan = db.get_one(Plan, account.plan_id)
            result.php_versions = php_policy.for_plan(db, plan, result.php_versions)
        return CronSettingsView(**result.model_dump(), limit=limit)


def site_tools(
    db: Session, agent: AgentClient, database_path: Path, site_id: int, user: User
) -> SiteToolsView:
    with db.begin():
        site, _ = _site(db, site_id, user.id)
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(
            db, database_path, site.account_id, owner_user_id=user.id
        ),
    ):
        return _read_site_state(db, agent, site_id, user.id).view()


def _read_site_state(
    db: Session, agent: AgentClient, site_id: int, owner_id: int
) -> SiteToolsState:
    with db.begin():
        site, account = _site(db, site_id, owner_id)
        domain, username = site.domain, account.username
    return reconcile_site_tools(db, agent, site_id, domain, username)


def reconcile_site_tools(
    db: Session, agent: AgentClient, site_id: int, domain: str, username: str
) -> SiteToolsState:
    observed = _response(
        SiteToolsState,
        run(agent.call("site.tools", {"domain": domain, "user": username})),
    )
    with write_transaction(db):
        site = db.get(Site, site_id)
        if site is None:
            raise sites.SiteNotFound("Site not found.")
        saved = _response(SiteToolsState, site.site_tools) if site.site_tools else None
        pending = (
            _response(SiteToolsState, site.pending_site_tools)
            if site.pending_site_tools is not None
            else None
        )
        if pending is not None and observed == pending:
            _commit_site_state(site, observed)
        elif saved is not None:
            if observed != saved:
                raise AgentConflictError(
                    "The applied site tools differ from SQLite. Restore the saved rules before editing."
                )
            site.pending_site_tools = None
        else:
            paths = {rule.path for rule in observed.protection}
            if set(site.protected_paths or ()) - paths:
                raise AgentConflictError(
                    "Expected site tools are missing. Restore the saved rules before editing."
                )
            # Import agent state written by earlier releases.
            _commit_site_state(site, observed)
    return observed


def _commit_site_state(site: Site, rules: SiteToolsState) -> None:
    site.site_tools = rules.model_dump(mode="json")
    site.protected_paths = sorted(rule.path for rule in rules.protection) or None
    site.pending_site_tools = None


def _redirect_key(rule: RedirectRule) -> tuple[str, str]:
    path = (rule.path.rstrip("/") or "/") if rule.mode == "prefix" else rule.path
    return path, rule.mode


def save_site_tools(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    user: User,
    data: SiteToolsUpdate,
    ip: str,
    require_license: Callable[[], None],
) -> SiteToolsView:
    with db.begin():
        site, _ = _site(db, site_id, user.id)
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(
            db, database_path, site.account_id, owner_user_id=user.id
        ),
    ):
        current = _read_site_state(db, agent, site_id, user.id)
        _check_revision(current.revision, data.revision)
        if any(not DIRECTORY_PATH.fullmatch(rule.path) for rule in data.protection):
            raise AgentValidationError(
                "Use a valid URL path for each protected directory."
            )
        current_paths = {rule.path for rule in current.protection}
        requested_paths = {rule.path.rstrip("/") or "/" for rule in data.protection}
        if (
            {_redirect_key(rule) for rule in data.redirects}
            - {_redirect_key(rule) for rule in current.redirects}
            or {rule.status for rule in data.errors}
            - {rule.status for rule in current.errors}
            or requested_paths - current_paths
        ):
            require_license()
        with db.begin():
            site, account = _site(db, site_id, user.id)
            _require_active(account)
        protection: list[JsonValue] = [
            {
                "path": rule.path,
                "username": rule.username,
                "password": rule.password.get_secret_value() if rule.password else None,
            }
            for rule in data.protection
        ]
        params: dict[str, JsonValue] = {
            **data.model_dump(mode="json", exclude={"protection"}),
            "protection": protection,
            "user": account.username,
            "domain": site.domain,
        }
        intended = _response(
            SiteToolsState, run(agent.call("site.prepare_tools", params))
        )
        if (
            intended.revision not in {current.revision, current.revision + 1}
            or {rule.path for rule in intended.protection} != requested_paths
        ):
            raise AgentProtocolError("The agent returned unexpected site rules.")
        action = "site.tools.update"
        target = f"site:{site_id}"
        details: dict[str, object] = {
            "revision": data.revision,
            "redirect_count": len(data.redirects),
            "error_page_count": len(data.errors),
            "protected_directory_count": len(data.protection),
        }
        with write_transaction(db):
            site, account = _site(db, site_id, user.id)
            _require_active(account)
            client_budgets.reserve(db, account.id, "site_tools")
            site.pending_site_tools = intended.model_dump(mode="json")
            audit(
                db,
                action,
                target,
                user_id=user.id,
                ip=ip,
                details=details,
                dispatch=True,
            )
        try:
            result = _apply(
                db,
                agent,
                "site.set_tools",
                {
                    "user": account.username,
                    "domain": site.domain,
                    "previous_revision": current.revision,
                    "rules": intended.model_dump(mode="json"),
                },
                SiteToolsState,
            )
        except AgentError as error:
            if error.before_dispatch:
                with write_transaction(db):
                    site.pending_site_tools = None
            raise
        if result != intended:
            raise AgentProtocolError("The agent returned unexpected site rules.")
        with write_transaction(db):
            _commit_site_state(site, result)
            if (
                actor_key_id(user.id) is not None
                and result.revision != current.revision
            ):
                audit(db, action, target, user_id=user.id, ip=ip, details=details)
        return result.view()


def release_cpanel_hold(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    actor_id: int,
    ip: str,
) -> None:
    with sites.lock_site(db, database_path, site_id):
        with db.begin():
            site = sites.get(db, site_id)
            account = accounts.get(db, site.account_id)
            accounts.require_available(account)
            _require_active(account)
            domain, username = site.domain, account.username
        current = reconcile_site_tools(db, agent, site_id, domain, username)
        if not current.import_hold:
            return
        intended = current.model_copy(
            update={"revision": current.revision + 1, "import_hold": False}
        )
        with write_transaction(db):
            site.pending_site_tools = intended.model_dump(mode="json")
            audit(
                db,
                "cpanel.apache_release",
                f"site:{site_id}",
                user_id=actor_id,
                ip=ip,
                dispatch=True,
            )
        result = _apply(
            db,
            agent,
            "site.set_tools",
            {
                "user": username,
                "domain": domain,
                "previous_revision": current.revision,
                "rules": intended.model_dump(mode="json"),
            },
            SiteToolsState,
        )
        if result != intended:
            raise AgentProtocolError(
                "The agent did not confirm the cPanel site release."
            )
        with write_transaction(db):
            _commit_site_state(site, result)
            audit(
                db, "cpanel.apache_released", f"site:{site_id}", user_id=actor_id, ip=ip
            )


def _apply[Model: BaseModel](
    db: Session,
    agent: AgentClient,
    operation: str,
    params: dict[str, JsonValue],
    model: type[Model],
) -> Model:
    with hosted_config.dispatch(db, agent.timeout) as deadline:
        return _response(
            model,
            run(agent.call(operation, {**params, "dispatch_deadline_ns": deadline})),
        )
