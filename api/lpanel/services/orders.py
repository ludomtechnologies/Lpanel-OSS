import asyncio
import logging
import re
from collections.abc import Callable, Sequence
from contextlib import suppress
from pathlib import Path
from secrets import compare_digest, token_hex
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import Engine, delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseService
from lpanel.models import (
    Account,
    AuditLog,
    Job,
    Order,
    OutboxEmail,
    PendingAccountCreate,
    PendingSignup,
    Plan,
    Site,
    User,
)
from lpanel.services import accounts, auth, jobs, mailer, plans, sites, system
from lpanel.services.audit import audit

PROVISION = "order.provision"
SIGNUP_PURGE_INTERVAL = 60.0
logger = logging.getLogger(__name__)


class OrderNotFound(Exception):
    pass


class OrderConflict(Exception):
    pass


class SignupReview(plans.PlanTerms):
    primary_domain: str
    confirm_only: bool


class ProvisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    order_id: int
    approver_id: int | None
    ip: str | None
    username: str
    account_id: int | None = None


def signup_email(value: str) -> str:
    value = value.strip().lower()
    invalid = "Use a single ASCII email address."
    if not value.isascii() or not re.fullmatch(r"[^@\s]+@[^@\s]+", value):
        raise ValueError(invalid)
    try:
        address = mailer.mailbox_address(value, "Email")
    except mailer.MailError:
        raise ValueError(invalid) from None
    if address.addr_spec != value:
        raise ValueError(invalid)
    return value


def signup(
    db: Session,
    settings: Settings,
    *,
    name: str,
    email: str,
    plan_slug: str,
    plan_revision: str | None,
    domain: str,
    honeypot: str,
    ip: str,
) -> None:
    with write_transaction(db):
        auth.charge_attempt(db, "signup", "client", ip, email, auth.utcnow())
    if honeypot:
        return
    domain = sites.primary_domain(domain, settings)
    with write_transaction(db):
        plan = plans.find_public_plan(db, plan_slug)
        if plan is None:
            raise OrderNotFound("Plan not found.")
        snapshot = plans.PlanSnapshot.model_validate(plan)
        if plan_revision is not None and not compare_digest(
            snapshot.signup_revision(settings.secret_key.get_secret_value()),
            plan_revision,
        ):
            raise OrderConflict(
                "This plan changed. Reload and review it before signing up."
            )
        user = db.scalar(select(User).where(User.email == email))
        order = _latest_signup_order(db, user)
        if not _signup_eligible(db, user, order):
            return
        confirm_only = user is not None and user.email_verified_at is not None
        digest, expires = auth.queue_token_message(
            db,
            settings,
            email,
            settings.panel_domain,
            "verify",
            {
                "name": name,
                "primary_domain": domain,
                "plan_name": f"{snapshot.name} ({snapshot.slug})",
                "confirm_order": confirm_only,
                "set_password": not confirm_only,
                "signup": True,
            },
        )
        db.merge(
            PendingSignup(
                email=email,
                name=name,
                primary_domain=domain,
                plan_snapshot=snapshot.model_dump(),
                confirm_only=confirm_only,
                token_hash=digest,
                expires_at=expires,
            )
        )
        audit(db, "order.signup_requested", "signup", ip=ip)


def _latest_signup_order(db: Session, user: User | None) -> Order | None:
    if user is None:
        return None
    return db.scalar(
        select(Order).where(Order.user_id == user.id).order_by(Order.id.desc()).limit(1)
    )


def _signup_eligible(db: Session, user: User | None, order: Order | None) -> bool:
    if user is None:
        return True
    if user.role != "client" or user.status != "active":
        return False
    if order is not None:
        return order.status == "rejected" or (
            order.status == "pending" and order.confirmed_at is None
        )
    if user.email_verified_at is None:
        return True
    # A legacy signup may have verified its mailbox after migration removed its
    # unconfirmed order. Let the mailbox owner submit a new order in that case.
    return (
        db.scalar(
            select(AuditLog.id)
            .where(AuditLog.user_id == user.id, AuditLog.action == "order.signup")
            .limit(1)
        )
        is not None
    )


def _pending_signup(db: Session, token: str) -> PendingSignup | None:
    return db.scalar(
        select(PendingSignup).where(PendingSignup.token_hash == auth.token_hash(token))
    )


def has_pending_signup(db: Session, token: str) -> bool:
    with db.begin():
        return _pending_signup(db, token) is not None


def signup_review(db: Session, token: str) -> SignupReview | None:
    with db.begin():
        pending = _pending_signup(db, token)
        if pending is None or pending.expires_at <= auth.utcnow():
            return None
        return SignupReview(
            **plans.PlanTerms.model_validate(pending.plan_snapshot).model_dump(),
            primary_domain=pending.primary_domain,
            confirm_only=pending.confirm_only,
        )


def confirm_signup(
    db: Session,
    token: str,
    ip: str,
    *,
    password: str | None,
    authorize: Callable[[], None],
) -> Literal["unknown", "invalid", "changed", "confirmed"]:
    # Hold the write lock from lookup through consumption so only the request
    # that can consume this link can spend an Argon2 slot.
    with write_transaction(db):
        now = auth.utcnow()
        pending = _pending_signup(db, token)
        auth.charge_attempt(
            db, "confirm_signup", "client", ip, pending.email if pending else None, now
        )
        if pending is None:
            return "unknown"
        if pending.expires_at <= now or pending.confirm_only != (password is None):
            return "invalid"
        snapshot = plans.PlanSnapshot.model_validate(pending.plan_snapshot)
        plan = db.get(Plan, snapshot.id)
        if (
            plan is None
            or not plan.is_public
            or plans.PlanSnapshot.model_validate(plan) != snapshot
        ):
            return "changed"
        user = db.scalar(select(User).where(User.email == pending.email))
        order = _latest_signup_order(db, user)
        verified = user is not None and user.email_verified_at is not None
        if verified != pending.confirm_only or not _signup_eligible(db, user, order):
            return "invalid"
        authorize()
        # Consume the link before hashing. A failed confirmation rolls this back.
        db.delete(pending)
        db.flush()
        if password is not None:
            with auth.password_hash_slot():
                password_hash = auth.password_hasher.hash(password)
            if user is None:
                user = User(email=pending.email, role="client")
                db.add(user)
            user.password_hash = password_hash
            user.name = pending.name
            user.email_verified_at = now
            db.flush()
            auth.invalidate_client_credentials(db, user.id, now)
            auth.record_auth_action(db, "auth.verify", user.id, ip)
        assert user is not None
        if order is None or order.status == "rejected":
            order = Order(user_id=user.id)
            db.add(order)
        order.plan_id = snapshot.id
        order.plan_snapshot = snapshot.model_dump()
        order.primary_domain = pending.primary_domain
        order.confirmed_at = now
        db.flush()
        audit(db, "order.confirm", f"order:{order.id}", user_id=user.id, ip=ip)
    return "confirmed"


def purge_expired_signups(engine: Engine) -> None:
    expired = PendingSignup.expires_at <= auth.utcnow()
    with Session(engine) as db:
        with db.begin():
            due = db.scalar(select(PendingSignup.email).where(expired).limit(1))
        if due is not None:
            with write_transaction(db):
                db.execute(delete(PendingSignup).where(expired))


async def run_signup_cleanup(engine: Engine, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(purge_expired_signups, engine)
        except SQLAlchemyError:
            logger.warning(
                "Could not purge expired signups. Retrying on the next interval."
            )
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=SIGNUP_PURGE_INTERVAL)


def list_orders(db: Session) -> Sequence[Order]:
    return db.scalars(select(Order).order_by(Order.id.desc())).all()


def _reviewed_order(db: Session, order_id: int, revision: int) -> Order:
    order = db.get(Order, order_id, populate_existing=True)
    if order is None:
        raise OrderNotFound("Order not found.")
    if order.revision != revision:
        raise OrderConflict("This order changed. Refresh and review it again.")
    return order


def _record_decision(
    db: Session,
    order: Order,
    action: str,
    note: str | None,
    user_id: int | None,
    ip: str | None,
) -> None:
    order.admin_note = note
    order.decided_at = auth.utcnow()
    audit(db, action, f"order:{order.id}", user_id=user_id, ip=ip)


def _account_name(db: Session, email: str) -> str:
    prefix = re.sub(r"[^a-z0-9]", "", email.lower().split("@", 1)[0])
    if not prefix[:1].isalpha():
        prefix = f"u{prefix}"
    # A suffix distinguishes clients who have the same mailbox name, including
    # reserved and already installed system usernames.
    while True:
        username = prefix[:20] + token_hex(6)
        if (
            db.get(PendingAccountCreate, username) is None
            and db.scalar(select(Account.id).where(Account.username == username))
            is None
        ):
            return username


def _confirmed_client(db: Session, order: Order) -> User:
    if order.confirmed_at is None:
        raise OrderConflict("The client must confirm the domain and plan by email.")
    user = db.get(User, order.user_id)
    if (
        user is None
        or user.role != "client"
        or user.status != "active"
        or user.email_verified_at is None
        or not user.email
    ):
        raise OrderConflict(
            "The order requires an active client with a verified email."
        )
    return user


def approve(
    db: Session,
    order_id: int,
    revision: int,
    note: str | None,
    user_id: int | None,
    ip: str | None,
) -> Job:
    with write_transaction(db):
        order = _reviewed_order(db, order_id, revision)
        if order.status not in ("pending", "failed"):
            raise OrderConflict("This order has already been decided.")
        user = _confirmed_client(db, order)
        if order.plan_id is None:
            raise OrderConflict("The order's plan no longer exists.")
        assert user.email is not None
        if order.status == "failed":
            request = _retry_request(db, order, user_id, ip)
            action = "order.retry"
            if note is None:
                note = order.admin_note
        else:
            request = ProvisionRequest(
                order_id=order.id,
                approver_id=user_id,
                ip=ip,
                username=_account_name(db, user.email),
            )
            action = "order.approve"
        order.status = "approved"
        order.provision_error = None
        _record_decision(db, order, action, note, user_id, ip)
        return jobs.enqueue(db, PROVISION, request.model_dump(), user_id=user_id, ip=ip)


def _retry_request(
    db: Session, order: Order, user_id: int | None, ip: str | None
) -> ProvisionRequest:
    previous = db.scalar(
        select(Job)
        .where(Job.kind == PROVISION, Job.params["order_id"].as_integer() == order.id)
        .order_by(Job.id.desc())
        .limit(1)
    )
    if previous is None or previous.status != "failed":
        raise OrderConflict("The failed provisioning job could not be found.")
    try:
        request = ProvisionRequest.model_validate(previous.params)
    except ValidationError:
        raise OrderConflict(
            "The failed job has an invalid provisioning request."
        ) from None
    account_id = request.account_id or previous.account_id
    if account_id is None and "account_id" not in previous.params:
        # Older jobs only recorded the account ID after creation succeeded.
        recorded_id = (previous.result or {}).get("account_id")
        if type(recorded_id) is int:
            account_id = recorded_id
        else:
            pending = db.get(PendingAccountCreate, request.username)
            if pending is not None:
                if (pending.owner_user_id, pending.plan_id) != (
                    order.user_id,
                    order.plan_id,
                ):
                    raise OrderConflict(
                        "The recorded account reservation no longer matches the order."
                    )
                account_id = pending.account_id
    return ProvisionRequest(
        order_id=order.id,
        approver_id=user_id,
        ip=ip,
        username=request.username,
        account_id=account_id,
    )


def reject(
    db: Session,
    order_id: int,
    revision: int,
    note: str | None,
    user_id: int | None,
    ip: str | None,
) -> None:
    with write_transaction(db):
        order = _reviewed_order(db, order_id, revision)
        if order.status != "pending":
            raise OrderConflict("This order has already been decided.")
        order.status = "rejected"
        _record_decision(db, order, "order.reject", note, user_id, ip)
        _queue_notice(db, order, "order_rejected")


def _queue_notice(db: Session, order: Order, template: str) -> None:
    user = db.get(User, order.user_id)
    if user is not None and user.email:
        db.add(
            OutboxEmail(
                to=user.email,
                template=template,
                context={"name": user.name, "primary_domain": order.primary_domain},
            )
        )


def _outcome(
    request: ProvisionRequest,
    *,
    error: str | None = None,
    result: jobs.JobResult = None,
) -> jobs.JobOutcome:
    def persist(db: Session) -> bool:
        order = db.get(Order, request.order_id)
        if order is None or order.status != "approved":
            return False
        order.status = "provisioned" if error is None else "failed"
        order.provision_error = error
        if error is None:
            _queue_notice(db, order, "order_approved")
        audit(
            db,
            f"order.{order.status}",
            f"order:{order.id}",
            user_id=request.approver_id,
            ip=request.ip,
        )
        return True

    return jobs.JobOutcome(result=result, error=error, persist=persist)


def _require_provisioning_license(licensing: LicenseService) -> None:
    if licensing.status().state == "restricted":
        raise OrderConflict("License restriction prevents provisioning.")


def _provision(
    agent: AgentClient,
    engine: Engine,
    database_path: Path,
    settings: Settings,
    licensing: LicenseService,
    job: Job,
) -> jobs.JobOutcome:
    request = ProvisionRequest.model_validate(job.params)
    result: dict[str, object] = {"username": request.username}
    stage = "Provisioning preflight"
    try:
        _require_provisioning_license(licensing)
        with Session(engine, expire_on_commit=False) as db:
            with db.begin():
                order = db.get(Order, request.order_id)
                if order is None or order.status != "approved":
                    return jobs.JobOutcome(error="Approved order not found.")
                _confirmed_client(db, order)
                plan = (
                    db.get(Plan, order.plan_id) if order.plan_id is not None else None
                )
                if plan is None:
                    raise OrderConflict("The order's plan no longer exists.")
                if plan.max_sites < 1:
                    raise OrderConflict("The plan must allow at least one site.")
                plan_id = plan.id
                domain = sites.primary_domain(order.primary_domain, settings)
                existing = db.scalar(
                    select(Site).where(
                        Site.domain == domain, Site.account_id == request.account_id
                    )
                )
                if existing is None:
                    sites.check_primary_domain_available(
                        db, order.user_id, domain, settings
                    )
                    php = None
                else:
                    php = existing.php_version

            if php is None:
                stage = "PHP-FPM discovery"
                info = asyncio.run(
                    system.call_agent(agent, "system.info", system.SystemInfo)
                )
                if not info.php_versions:
                    raise OrderConflict("No PHP-FPM version is installed.")
                php = max(
                    info.php_versions,
                    key=lambda version: tuple(map(int, version.split("."))),
                )

            stage = "Account creation"
            _require_provisioning_license(licensing)
            account = accounts.create(
                db,
                agent,
                database_path=database_path,
                owner_user_id=order.user_id,
                plan_id=plan_id,
                username=request.username,
                user_id=request.approver_id,
                ip=request.ip,
                provision_job_id=job.id,
                reserved_account_id=request.account_id,
            )
            result["account_id"] = account.id
            stage = "Primary site creation"
            _require_provisioning_license(licensing)
            site = sites.create(
                db,
                agent,
                database_path=database_path,
                settings=settings,
                account_id=account.id,
                domain=domain,
                aliases=[],
                php_version=php,
                user_id=request.approver_id,
                ip=request.ip,
                provision_plan_id=plan_id,
            )
            result["site_id"] = site.id
    except AgentError as exc:
        return _outcome(request, error=f"{stage} failed ({exc.code}).", result=result)
    except (
        accounts.AccountConflict,
        accounts.AccountNotFound,
        accounts.AccountValidationError,
        sites.SiteConflict,
        sites.SiteValidationError,
        OrderConflict,
    ) as exc:
        return _outcome(request, error=str(exc), result=result)
    except Exception as exc:  # noqa: BLE001 - finish the order even on unexpected failures
        logger.warning(
            "Order job %s failed during %s (%s)", job.id, stage, type(exc).__name__
        )
        return _outcome(request, error=f"{stage} failed.", result=result)
    return _outcome(request, result=result)


async def provision(
    agent: AgentClient,
    engine: Engine,
    database_path: Path,
    settings: Settings,
    licensing: LicenseService,
    job: Job,
) -> jobs.JobOutcome:
    return await jobs.run_db_operation(
        _provision, agent, engine, database_path, settings, licensing, job
    )


def _recover(engine: Engine, job: Job) -> jobs.JobOutcome:
    request = ProvisionRequest.model_validate(job.params)
    result: dict[str, object] = {"username": request.username}
    if job.account_id is not None:
        result["account_id"] = job.account_id
        with Session(engine) as db:
            site_id = db.scalar(
                select(Site.id)
                .join(Order, Order.primary_domain == Site.domain)
                .join(Account, Account.id == Site.account_id)
                .where(
                    Order.id == request.order_id,
                    Account.id == job.account_id,
                    Account.owner_user_id == Order.user_id,
                    Account.username == request.username,
                    Account.plan_id == Order.plan_id,
                    Account.deletion_pending.is_(False),
                    Account.status == "active",
                    Site.aliases == [],
                    Site.pending_operation.is_(None),
                )
            )
        if site_id is not None:
            result["site_id"] = site_id
            return _outcome(request, result=result)
    return _outcome(
        request,
        error="Provisioning was interrupted. Retry the order to resume.",
        result=result,
    )


async def recover(engine: Engine, job: Job) -> jobs.JobOutcome:
    return await jobs.run_db_operation(_recover, engine, job)
