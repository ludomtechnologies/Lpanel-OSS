import asyncio
import base64
import hmac
import logging
import re
import secrets
from collections.abc import Callable
from datetime import timedelta
from time import monotonic_ns
from typing import Literal, cast

from cryptography.fernet import Fernet, InvalidToken
from idna import IDNAError, encode
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationError,
    model_validator,
)
from sqlalchemy import Engine, ScalarSelect, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import BOOT_ID_PATH, AgentClient, AgentError
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.models import Account, Database, Job, Plan, Site, User
from lpanel.services import accounts, auth, client_budgets, jobs, plans
from lpanel.services.audit import audit

INSTALL = "appinstall.run"
PASSWORD_TTL = timedelta(minutes=10)
COMPLETED_PASSWORD_TTL = timedelta(minutes=2)
PHASES = {
    "download",
    "extract",
    "composer_project",
    "create_database",
    "run",
    "write_file",
    "set_docroot",
    "cron",
    "queue_worker",
    "cleanup",
    "publish",
    "rollback",
    "rollback_complete",
    "prepare",
    "tools",
}
ERRORS = {
    "validation": "The agent rejected the installation settings.",
    "not_found": "The site or requested release is unavailable.",
    "conflict": "The site, install path, or database is unavailable for installation.",
    "config_test_failed": "The server configuration could not be applied.",
    "timeout": "The installation timed out.",
}
logger = logging.getLogger(__name__)


class AppInstallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app: Literal["wordpress", "laravel", "joomla"]
    version: str = Field(min_length=1, max_length=128)
    path: str = Field(
        default="/",
        max_length=201,
        pattern=r"^/(?:[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}(?:/[a-zA-Z0-9][a-zA-Z0-9_-]{0,63})*)?$",
    )
    admin_user: str | None = Field(
        default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,59}$"
    )
    admin_email: str | None = Field(default=None, max_length=254)

    @model_validator(mode="after")
    def check_recipe(self) -> "AppInstallRequest":
        if self.app == "laravel":
            if (
                self.path != "/"
                or self.admin_user is not None
                or self.admin_email is not None
            ):
                raise ValueError(
                    "Laravel requires the root path and has no built-in admin login."
                )
            if not re.fullmatch(r"[0-9.*xX^~<>=!| ,\-]+", self.version) or (
                self.version != "*" and not re.search(r"[0-9]", self.version)
            ):
                raise ValueError("Enter a Composer version constraint for Laravel.")
            return self

        number = r"(?:0|[1-9][0-9]*)"
        release = rf"{number}\.{number}\.{number}"
        if self.app == "wordpress":
            release = rf"{number}\.{number}(?:\.{number})?"
        version_limit = (
            30 if self.app == "wordpress" and self.version.count(".") == 1 else 32
        )
        if len(self.version) > version_limit or not re.fullmatch(release, self.version):
            raise ValueError("Enter a stable release version.")
        if not self.admin_user or not self.admin_email:
            raise ValueError("An administrator username and email are required.")
        local, _, domain = self.admin_email.partition("@")
        domain = domain.lower()
        try:
            if (
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+\-]{0,63}", local)
                or "." not in domain
                or not domain.isascii()
                or encode(domain).decode() != domain
                or all(label.isdigit() for label in domain.split("."))
            ):
                raise ValueError
        except (IDNAError, ValueError):
            raise ValueError("Enter a valid administrator email address.") from None
        self.admin_email = f"{local}@{domain}"
        return self


class SiteNotFound(Exception):
    pass


def latest_job_id() -> ScalarSelect[int]:
    return (
        select(Job.id)
        .where(
            Job.account_id == Site.account_id,
            Job.kind == INSTALL,
            Job.params["site_id"].as_integer() == Site.id,
        )
        .correlate(Site)
        .order_by(Job.id.desc())
        .limit(1)
        .scalar_subquery()
    )


def pending_for_site(db: Session, account_id: int, site_id: int) -> bool:
    return (
        db.scalar(
            select(Job.id)
            .where(
                Job.kind == INSTALL,
                Job.account_id == account_id,
                Job.params["site_id"].as_integer() == site_id,
                Job.status.in_(("queued", "running")),
            )
            .limit(1)
        )
        is not None
    )


def _password_cipher(secret: str) -> Fernet:
    key = hmac.digest(secret.encode(), b"lpanel-app-install-password", "sha256")
    return Fernet(base64.urlsafe_b64encode(key))


def _require_laravel_limits(db: Session, plan_id: int) -> plans.LaravelLimits:
    limits = db.scalar(select(Plan.laravel_limits).where(Plan.id == plan_id))
    try:
        return plans.LaravelLimits.model_validate(limits)
    except ValidationError:
        raise accounts.AccountConflict(
            "Laravel requires valid resource limits on the account's hosting plan."
        ) from None


def queue(
    db: Session,
    site_id: int,
    owner_id: int,
    ip: str,
    body: AppInstallRequest,
    secret: str,
    authorize: Callable[[], None],
) -> tuple[Job, str | None]:
    with write_transaction(db):
        target = db.execute(
            select(Site, Account)
            .join(Account)
            .where(Site.id == site_id, Account.owner_user_id == owner_id)
        ).one_or_none()
        if target is None:
            raise SiteNotFound
        site, account = target
        authorize()
        if (
            account.status != "active"
            or account.deletion_pending
            or site.pending_operation
        ):
            raise accounts.AccountConflict("The site is unavailable for installation.")
        outstanding = (
            select(Job.id)
            .join(Account)
            .where(
                Account.owner_user_id == owner_id,
                Job.kind == INSTALL,
                Job.status.in_(("queued", "running")),
            )
        )
        if db.scalar(outstanding.limit(1)) is not None:
            raise accounts.AccountConflict(
                "You already have an app installation in progress."
            )
        if not accounts.has_capacity(db, account.id, Database):
            raise accounts.AccountConflict(
                "The account has reached its plan's database limit."
            )
        if body.app == "laravel":
            _require_laravel_limits(db, account.plan_id)
        client_budgets.reserve(db, account.id, "databases")
        if body.app != "laravel" and not secret:
            raise accounts.AccountConflict(
                "The panel secret key is required to generate a password."
            )

        password = f"{secrets.token_hex(24)}Aa1!" if body.app != "laravel" else None
        request_id = secrets.token_hex(16)
        database = Database(
            account_id=account.id,
            name=f"{account.username}_{request_id[:16]}",
            db_user=f"{account.username}_{request_id[:16]}",
            pending_operation={"action": "appinstall", "install_id": request_id},
        )
        db.add(database)
        db.flush()
        job = jobs.enqueue(
            db,
            INSTALL,
            {
                "site_id": site_id,
                "owner_id": owner_id,
                "database_id": database.id,
                "agent_params": {
                    "site_id": {"user": account.username, "domain": site.domain},
                    "request_id": request_id,
                    "app": body.app,
                    "version": body.version,
                    "path": body.path,
                    "db_name": database.name,
                    "locale": "en_US",
                    "admin_user": body.admin_user or "admin",
                    "admin_email": body.admin_email or "admin@example.invalid",
                },
            },
            account_id=account.id,
            user_id=owner_id,
            ip=ip,
        )
        if password is not None:
            job.app_install_credential = (
                _password_cipher(secret).encrypt(password.encode()).decode()
            )
            job.app_install_handoff = job.app_install_credential
            job.app_install_handoff_expires_at = auth.utcnow() + PASSWORD_TTL
        return job, password


def _clear_handoff(job: Job) -> None:
    job.app_install_handoff = None
    job.app_install_handoff_expires_at = None


def password_available(job: Job, owner_id: int) -> bool:
    return (
        job.kind == INSTALL
        and job.params.get("owner_id") == owner_id
        and job.status != "failed"
        and job.app_install_handoff is not None
        and job.app_install_handoff_expires_at is not None
        and job.app_install_handoff_expires_at > auth.utcnow()
    )


def retrieve_password(
    db: Session, job_id: int, owner_id: int, ip: str, secret: str
) -> str | None:
    with write_transaction(db):
        owner = db.get(User, owner_id, populate_existing=True)
        if owner is None or owner.status != "active" or owner.role != "client":
            return None
        job = jobs.find_job(db, job_id, owner_user_id=owner_id)
        if (
            job is None
            or job.kind != INSTALL
            or job.params.get("owner_id") != owner_id
            or job.status == "failed"
            or job.app_install_handoff is None
        ):
            return None
        token, expires_at = (
            job.app_install_handoff,
            job.app_install_handoff_expires_at,
        )
        password = None
        if expires_at is not None and expires_at > auth.utcnow():
            try:
                password = _password_cipher(secret).decrypt(token.encode()).decode()
            except InvalidToken:
                pass
        _clear_handoff(job)
        audit(
            db,
            "appinstall.password_retrieve"
            if password is not None
            else "appinstall.password_discard",
            f"job:{job_id}",
            user_id=owner_id,
            ip=ip,
        )
        return password


def purge_expired_passwords(engine: Engine) -> None:
    expired = Job.app_install_handoff_expires_at <= auth.utcnow()
    with Session(engine) as db:
        with db.begin():
            due = db.scalar(select(Job.id).where(expired).limit(1))
        if due is not None:
            with write_transaction(db):
                db.execute(
                    update(Job)
                    .where(expired)
                    .values(
                        app_install_handoff=None, app_install_handoff_expires_at=None
                    )
                )


async def run_password_cleanup(engine: Engine, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(purge_expired_passwords, engine)
        except SQLAlchemyError:
            logger.warning("Could not purge expired app installation passwords.")
        try:
            await asyncio.wait_for(stop.wait(), timeout=60)
        except TimeoutError:
            pass


def _progress(engine: Engine, job_id: int, phase: str, step: int = 0) -> None:
    with Session(engine) as db, write_transaction(db):
        job = db.get(Job, job_id)
        if job is not None and job.status == "running":
            job.result = {"phase": phase, "step": step}


def _authorized_params(
    db: Session, job: Job, licensing: LicenseService
) -> dict[str, JsonValue]:
    owner = db.scalar(select(User).where(User.id == job.params["owner_id"]))
    if owner is None or owner.status != "active" or owner.role != "client":
        raise accounts.AccountConflict(
            "The installation owner is no longer an active client."
        )
    account = db.scalar(select(Account).where(Account.id == job.account_id))
    if (
        account is None
        or account.owner_user_id != owner.id
        or account.status != "active"
        or account.deletion_pending
    ):
        raise accounts.AccountConflict(
            "The hosting account is unavailable for installation."
        )
    site = db.scalar(select(Site).where(Site.id == job.params["site_id"]))
    params = _agent_params(job).copy()
    if (
        site is None
        or site.account_id != account.id
        or site.pending_operation is not None
        or params["site_id"] != {"user": account.username, "domain": site.domain}
    ):
        raise accounts.AccountConflict("The site is unavailable for installation.")
    plan = db.get_one(Plan, account.plan_id)
    params["max_user_connections"] = plan.max_db_user_connections
    if params["app"] == "laravel":
        params["queue_limits"] = _require_laravel_limits(
            db, account.plan_id
        ).model_dump()
    licensing.require_active()
    return params


def _authorize_before_tools(
    engine: Engine, job: Job, licensing: LicenseService
) -> None:
    with Session(engine) as db, db.begin():
        _authorized_params(db, job, licensing)


def _dispatch(
    engine: Engine, job_id: int, licensing: LicenseService
) -> dict[str, JsonValue] | None:
    with Session(engine) as db, write_transaction(db):
        job = db.get(Job, job_id)
        if job is None or job.status != "running":
            return None
        params = _authorized_params(db, job, licensing)
        cutoff = monotonic_ns() + 60_000_000_000
        job.params = {
            **job.params,
            "boot_id": BOOT_ID_PATH.read_text().strip(),
            "dispatch_deadline_ns": cutoff,
        }
        job.app_install_credential = None
        return {**params, "dispatch_deadline_ns": cutoff}


def _agent_params(job: Job) -> dict[str, JsonValue]:
    return cast(dict[str, JsonValue], job.params["agent_params"])


def _outcome(
    job: Job,
    *,
    error: str | None = None,
    phase: str | None = None,
    version: str | None = None,
) -> jobs.JobOutcome:
    params = _agent_params(job)
    database_id = job.params["database_id"]
    assert isinstance(database_id, int)

    def persist(db: Session) -> bool:
        current = db.get(Job, job.id)
        assert current is not None
        current.app_install_credential = None
        database = db.get(Database, database_id)
        if (
            database is None
            or database.account_id != job.account_id
            or database.pending_operation
            != {"action": "appinstall", "install_id": params["request_id"]}
        ):
            _clear_handoff(current)
            return False
        if error is None:
            database.pending_operation = None
            if current.app_install_handoff_expires_at is not None:
                now = auth.utcnow()
                if current.app_install_handoff_expires_at <= now:
                    _clear_handoff(current)
                else:
                    current.app_install_handoff_expires_at = min(
                        current.app_install_handoff_expires_at,
                        now + COMPLETED_PASSWORD_TTL,
                    )
        else:
            _clear_handoff(current)
            db.delete(database)
        return True

    result: dict[str, object] = {"phase": phase} if phase else {}
    if error is None:
        result.update(app=params["app"], path=params["path"])
        if version is not None:
            result["version"] = version
    return jobs.JobOutcome(result=result or None, error=error, persist=persist)


async def run_job(
    engine: Engine,
    agent: AgentClient,
    settings_secret: str,
    licensing: LicenseService,
    job: Job,
) -> jobs.JobOutcome:
    params = _agent_params(job)
    token = job.app_install_credential
    try:
        password = (
            _password_cipher(settings_secret).decrypt(token.encode()).decode()
            if token is not None
            else secrets.token_hex(24)
        )
        if token is None and params["app"] != "laravel":
            raise InvalidToken
    except InvalidToken:
        return _outcome(
            job, error="The panel could not recover the generated password."
        )

    last_phase = "prepare"

    async def progress(step: int, phase: str) -> None:
        nonlocal last_phase
        if phase not in PHASES:
            return
        last_phase = phase
        try:
            await jobs.run_db_operation(_progress, engine, job.id, phase, step)
        except SQLAlchemyError:
            logger.warning(
                "Could not record app installation progress for job %s", job.id
            )

    if params["app"] in ("wordpress", "laravel"):
        try:
            await jobs.run_db_operation(_authorize_before_tools, engine, job, licensing)
        except (LicenseRestricted, accounts.AccountConflict) as error:
            return _outcome(job, error=str(error))
        except SQLAlchemyError:
            return _outcome(job, error="The installation could not be started.")
        await progress(0, "tools")
        try:
            await agent.call("tools.ensure")
        except AgentError:
            return _outcome(
                job, error="The required installation tools could not be prepared."
            )
    await progress(0, "prepare")
    try:
        dispatch_params = await jobs.run_db_operation(
            _dispatch, engine, job.id, licensing
        )
    except (LicenseRestricted, accounts.AccountConflict) as error:
        return _outcome(job, error=str(error))
    except (OSError, SQLAlchemyError):
        # A database commit error can leave the dispatch fence visible. No RPC was sent.
        return _outcome(job, error="The installation could not be started.")
    if dispatch_params is None:
        return _outcome(job, error="The site is unavailable for installation.")
    try:
        result = await agent.call(
            INSTALL,
            dispatch_params,
            stdin=password,
            on_progress=progress,
        )
    except AgentError as error:
        message = ERRORS.get(error.code, "The app installation could not be completed.")
        if last_phase == "rollback_complete":
            return _outcome(job, error=message, phase=last_phase)
        if error.before_dispatch or (
            last_phase == "prepare"
            and error.code in {"validation", "not_found", "conflict"}
        ):
            return _outcome(job, error=message)
        job.params = {**job.params, "reconcile_error": message}
        try:
            await jobs.run_db_operation(
                _record_reconcile_error, engine, job.id, message
            )
        except SQLAlchemyError:
            logger.warning(
                "Could not record the failure reason for app installation job %s",
                job.id,
            )
        return jobs.JobOutcome(reconcile=True)
    if (
        isinstance(result, dict)
        and result.get("database") == params["db_name"]
        and result.get("app") == params["app"]
        and result.get("path") == params["path"]
        and isinstance(version := result.get("version"), str)
        and re.fullmatch(r"v?[0-9]+\.[0-9]+(?:\.[0-9]+)?", version)
    ):
        return _outcome(job, version=version)
    return jobs.JobOutcome(reconcile=True)


def _current_job(engine: Engine, job_id: int) -> Job | None:
    with Session(engine) as db:
        return db.get(Job, job_id)


def _record_reconcile_error(engine: Engine, job_id: int, message: str) -> None:
    with Session(engine) as db, write_transaction(db):
        job = db.get(Job, job_id)
        if job is not None and job.status == "running":
            job.params = {**job.params, "reconcile_error": message}


async def recover(
    engine: Engine, agent: AgentClient, job: Job
) -> jobs.JobOutcome | None:
    current = await jobs.run_db_operation(_current_job, engine, job.id)
    if current is None:
        return jobs.JobOutcome(error="The installation job was removed.")
    cutoff = current.params.get("dispatch_deadline_ns")
    if not isinstance(cutoff, int):
        return _outcome(
            current,
            error="Installation stopped before starting. Start a new installation.",
        )
    phase = (current.result or {}).get("phase")
    reason = current.params.get("reconcile_error", job.params.get("reconcile_error"))
    message = (
        reason if isinstance(reason, str) else "The app installation did not complete."
    )
    if phase == "rollback_complete":
        return _outcome(current, error=message, phase=phase)
    reconciling_phase = "rollback" if phase == "rollback" else "checking"
    if phase != reconciling_phase:
        await jobs.run_db_operation(_progress, engine, job.id, reconciling_phase)

    try:
        boot_id = BOOT_ID_PATH.read_text().strip()
    except OSError:
        return None
    if current.params["boot_id"] == boot_id and monotonic_ns() < cutoff:
        return None

    params = _agent_params(current)
    try:
        status = await agent.call(
            "appinstall.status",
            {key: params[key] for key in ("site_id", "path", "request_id")},
        )
    except AgentError:
        return None
    if isinstance(status, dict) and status.get("state") in ("installed", "committed"):
        return _outcome(current)
    if isinstance(status, dict) and status.get("state") == "absent":
        return _outcome(
            current,
            error=message,
            phase="rollback_complete" if phase == "rollback" else "not_committed",
        )
    return None
