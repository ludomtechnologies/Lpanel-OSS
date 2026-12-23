import asyncio
import logging
import re
from collections.abc import Callable, Sequence
from contextlib import nullcontext, suppress
from pathlib import Path
from secrets import compare_digest, token_hex
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import Engine, Select, delete, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseService
from lpanel.models import (
    Account,
    AuditLog,
    BillingInvoice,
    Database,
    Job,
    Order,
    OutboxEmail,
    PendingAccountCreate,
    PendingSignup,
    Plan,
    Site,
    User,
)
from lpanel.services import (
    accounts,
    auth,
    billing,
    checkout_attempts,
    hosted_config,
    jobs,
    mailer,
    php_policy,
    plans,
    resellers,
    site_settings,
    sites,
    stripe,
    system,
)
from lpanel.services.audit import audit

PROVISION = "order.provision"
CLI_ACTOR_USERNAME = "@lpanel-cli"
CLI_ACTOR_IP = "127.0.0.1"
INVALID_PROVISION_REQUEST = "Invalid provisioning job parameters."
SIGNUP_PURGE_INTERVAL = 60.0
logger = logging.getLogger(__name__)


class OrderNotFound(Exception):
    pass


class OrderConflict(Exception):
    pass


class OrderForbidden(Exception):
    pass


class SignupReview(plans.PlanTerms):
    primary_domain: str
    confirm_only: bool


class ProvisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    order_id: int = Field(gt=0, le=2**63 - 1)
    approver_id: int | None = Field(le=2**63 - 1, ge=-(2**63))
    ip: str | None
    username: str = Field(pattern=accounts.USERNAME_PATTERN)
    account_id: int | None = Field(default=None, gt=0, le=2**63 - 1)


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
        if mailer.signup_queue_full(db):
            raise auth.RateLimited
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
        rules = billing.policy(db)
        if rules.enabled and snapshot.price_cents > 0:
            try:
                billing.payable_invoice_tax(
                    db,
                    settings,
                    snapshot.price_cents,
                    snapshot.currency,
                    rules.tax_basis_points,
                )
            except (stripe.StripeError, billing.InvoicePaymentUnavailable) as exc:
                raise OrderConflict(
                    "This plan is unavailable for payment. Contact the hosting provider."
                ) from exc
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
        select(Order)
        .where(Order.user_id == user.id, Order.upgrade_account_id.is_(None))
        .order_by(Order.id.desc())
        .limit(1)
    )


def _verified_client(user: User | None) -> bool:
    return (
        user is not None
        and user.role == "client"
        and user.status == "active"
        and user.email_verified_at is not None
        and bool(user.email)
    )


def _account_plan_query(owner_id: int) -> Select[tuple[Account, Plan, int, int]]:
    return (
        select(
            Account,
            Plan,
            accounts.resource_count(Site),
            accounts.resource_count(Database),
        )
        .join(Plan)
        .where(Account.owner_user_id == owner_id)
    )


def _eligible_upgrade(
    plan: Plan,
    current: Plan,
    provisioned_disk_mb: int | None,
    site_count: int,
    database_count: int,
) -> bool:
    return (
        plan.is_public
        and plan.reseller_id is None
        and current.reseller_id is None
        and plan.id != current.id
        and plan.disk_mb == provisioned_disk_mb
        and plan.disk_mb >= current.disk_mb
        and plan.bandwidth_gb >= current.bandwidth_gb
        and (
            plan.inode_limit is None
            or (
                current.inode_limit is not None
                and plan.inode_limit >= current.inode_limit
            )
        )
        and plan.dedicated_ips >= current.dedicated_ips
        and plan.max_sites >= max(current.max_sites, site_count)
        and plan.max_databases >= max(current.max_databases, database_count)
        and plan.remote_mysql_source_limit >= current.remote_mysql_source_limit
    )


def _upgrade_orders(owner_id: int) -> Select[tuple[Order]]:
    return select(Order).where(
        Order.user_id == owner_id,
        Order.status == "pending",
        Order.upgrade_account_id.is_not(None),
    )


def upgrade_options(
    db: Session, user: User
) -> list[tuple[Account, Plan, list[Plan], Order | None]]:
    public_plans = plans.list_plans(db, public_only=True)
    pending = {
        order.upgrade_account_id: order
        for order in db.scalars(_upgrade_orders(user.id))
    }
    return [
        (
            account,
            current,
            [
                plan
                for plan in public_plans
                if _verified_client(user)
                and _eligible_upgrade(
                    plan,
                    current,
                    account.provisioned_disk_mb,
                    site_count,
                    database_count,
                )
            ],
            pending.get(account.id),
        )
        for account, current, site_count, database_count in db.execute(
            _account_plan_query(user.id)
            .where(Account.status == "active", Account.deletion_pending.is_(False))
            .order_by(Account.id)
        ).tuples()
    ]


def replacement_options(db: Session, user: User) -> tuple[Order, list[Plan]] | None:
    if (
        not _verified_client(user)
        or db.scalar(
            select(Account.id).where(Account.owner_user_id == user.id).limit(1)
        )
        is not None
    ):
        return None
    latest = _latest_signup_order(db, user)
    if latest is None:
        return None
    if latest.status in ("pending", "approved") and latest.confirmed_at is not None:
        return latest, []
    if not site_settings.signups_open(db) or not _can_replace_order(db, latest):
        return None
    return latest, [
        plan
        for plan in plans.list_plans(db, public_only=True)
        if plan.max_sites >= 1 and accounts.valid_disk_quota(plan.disk_mb)
    ]


def _can_replace_order(db: Session, order: Order) -> bool:
    return order.status == "rejected" or failed_retry_mode(db, order) == "edit"


def available_primary_domain(
    db: Session, owner_id: int, domain: str, settings: Settings
) -> str:
    try:
        normalized = sites.primary_domain(domain, settings)
        return sites.check_primary_domain_available(db, owner_id, normalized, settings)
    except sites.SiteNameReserved as exc:
        raise OrderConflict(str(exc)) from None


def _reviewed_plan(
    db: Session, slug: str, revision: str, settings: Settings
) -> tuple[Plan, plans.PlanSnapshot]:
    plan = plans.find_public_plan(db, slug)
    if plan is None:
        raise OrderConflict("This plan is no longer available.")
    snapshot = plans.PlanSnapshot.model_validate(plan)
    if not compare_digest(
        snapshot.signup_revision(settings.secret_key.get_secret_value()), revision
    ):
        raise OrderConflict("This plan changed. Refresh and review it again.")
    return plan, snapshot


def _new_client_order(
    db: Session,
    user: User,
    snapshot: plans.PlanSnapshot,
    domain: str,
    ip: str,
    *,
    account_id: int | None = None,
) -> Order:
    order = Order(
        user_id=user.id,
        plan_id=snapshot.id,
        plan_snapshot=snapshot.model_dump(),
        primary_domain=domain,
        upgrade_account_id=account_id,
        confirmed_at=auth.utcnow(),
    )
    db.add(order)
    db.flush()
    action = (
        "order.upgrade_requested"
        if account_id is not None
        else "order.replacement_requested"
    )
    audit(db, action, f"order:{order.id}", user_id=user.id, ip=ip)
    return order


def request_upgrade(
    db: Session,
    settings: Settings,
    user: User,
    *,
    account_id: int,
    slug: str,
    revision: str,
    ip: str,
    authorize: Callable[[], None],
) -> Order:
    with write_transaction(db):
        target = db.execute(
            _account_plan_query(user.id).where(Account.id == account_id)
        ).one_or_none()
        if target is None:
            raise OrderNotFound("Account not found.")
        account, current, site_count, database_count = target
        authorize()
        if not _verified_client(user):
            raise OrderForbidden("Verify your email before submitting an order.")
        if account.lifecycle_status != "active":
            raise OrderConflict("This account is unavailable for upgrades.")
        if (
            db.scalar(
                _upgrade_orders(user.id).where(Order.upgrade_account_id == account.id)
            )
            is not None
        ):
            raise OrderConflict("This account already has a pending upgrade.")
        plan, snapshot = _reviewed_plan(db, slug, revision, settings)
        if not _eligible_upgrade(
            plan, current, account.provisioned_disk_mb, site_count, database_count
        ):
            raise OrderConflict(
                "This plan is unavailable as an upgrade for this account."
            )
        return _new_client_order(db, user, snapshot, "", ip, account_id=account.id)


def request_replacement(
    db: Session,
    settings: Settings,
    user: User,
    *,
    rejected_order_id: int,
    slug: str,
    revision: str,
    domain: str,
    ip: str,
) -> Order:
    identity = str(user.id)
    # An exhausted budget needs no write lock. Recheck when reserving to
    # serialize concurrent attempts, and commit before evaluating the order.
    with db.begin():
        auth.check_attempt(
            db, "signup_replacement", "client", ip, identity, auth.utcnow()
        )
    with write_transaction(db):
        auth.charge_attempt(
            db, "signup_replacement", "client", ip, identity, auth.utcnow()
        )
    with write_transaction(db):
        if not _verified_client(user):
            raise OrderForbidden("Verify your email before submitting an order.")
        if not site_settings.signups_open(db):
            raise OrderForbidden("Signups are currently closed.")
        latest = _latest_signup_order(db, user)
        if (
            latest is None
            or latest.id != rejected_order_id
            or not _can_replace_order(db, latest)
            or db.scalar(
                select(Account.id).where(Account.owner_user_id == user.id).limit(1)
            )
            is not None
        ):
            raise OrderConflict("You do not have an order eligible for replacement.")
        plan, snapshot = _reviewed_plan(db, slug, revision, settings)
        if plan.max_sites < 1:
            raise OrderConflict("The plan must allow at least one site.")
        if not accounts.valid_disk_quota(plan.disk_mb):
            raise OrderConflict("The plan disk quota must be 1–4,294,967,295 MiB.")
        domain = available_primary_domain(db, user.id, domain, settings)
        order = _new_client_order(db, user, snapshot, domain, ip)
        _issue_order_invoice(db, settings, order, user)
        return order


def _issue_order_invoice(
    db: Session, settings: Settings, order: Order, owner: User
) -> None:
    try:
        billing.issue_order_invoice(db, settings, order, owner)
    except (stripe.StripeError, billing.InvoicePaymentUnavailable) as exc:
        raise OrderConflict(
            "This plan is unavailable for payment. Contact the hosting provider."
        ) from exc


def _signup_eligible(db: Session, user: User | None, order: Order | None) -> bool:
    if user is None:
        return True
    if user.role != "client" or user.reseller_id is not None or user.status != "active":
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
        select(PendingSignup)
        .where(PendingSignup.token_hash == auth.token_hash(token))
        .execution_options(populate_existing=True)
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
    settings: Settings,
    token: str,
    ip: str,
    *,
    password: str | None,
    authorize: Callable[[], None],
) -> Literal["unknown", "invalid", "changed", "confirmed"]:
    if password is not None:
        auth.validate_new_password(password)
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
        authorize()

    password_hash = None
    if password is not None:
        with auth.password_hash_slot():
            password_hash = auth.password_hasher.hash(password)

    # A concurrent confirmation, signup replacement or expiry may have
    # invalidated the link while Argon2 was running.
    with write_transaction(db):
        now = auth.utcnow()
        pending = _pending_signup(db, token)
        if (
            pending is None
            or pending.expires_at <= now
            or pending.confirm_only != (password_hash is None)
        ):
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
        db.delete(pending)
        if password_hash is not None:
            if user is None:
                user = User(email=pending.email, role="client")
                db.add(user)
            user.password_hash = password_hash
            user.name = pending.name
            user.email_verified_at = now
            db.flush()
            auth.invalidate_user_credentials(db, user.id, now)
            auth.clear_login_attempts(db, user)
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
        _issue_order_invoice(db, settings, order, user)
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
    *,
    details: dict[str, object] | None = None,
) -> None:
    order.admin_note = note
    order.decided_at = auth.utcnow()
    audit(db, action, f"order:{order.id}", user_id=user_id, ip=ip, details=details)


def _account_name(db: Session, email: str, settings: Settings) -> str:
    prefix = re.sub(r"[^a-z0-9]", "", email.lower().split("@", 1)[0])
    if not prefix[:1].isalpha():
        prefix = f"u{prefix}"
    # A suffix distinguishes clients who have the same mailbox name, including
    # reserved and already installed system usernames.
    prefix_limit = 3 if settings.mysql_provider == "percona" else 20
    while True:
        username = prefix[:prefix_limit] + token_hex(6)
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
    if user is None or not _verified_client(user):
        raise OrderConflict(
            "The order requires an active client with a verified email."
        )
    return user


def _approve_upgrade(
    db: Session, order: Order, note: str | None, user_id: int | None, ip: str | None
) -> tuple[Job, bool]:
    target = db.execute(
        _account_plan_query(order.user_id).where(Account.id == order.upgrade_account_id)
    ).one_or_none()
    if target is None:
        raise OrderConflict("The account no longer exists.")
    account, current, site_count, database_count = target
    # An unfinished hosting order needs its original plan to resume provisioning.
    # Older jobs may only record the account ID in their result.
    unfinished_provisioning = (
        select(Job.id)
        .join(Order, Order.id == Job.params["order_id"].as_integer())
        .where(
            Order.user_id == account.owner_user_id,
            Order.upgrade_account_id.is_(None),
            Order.status.in_(("approved", "failed")),
            Job.kind == PROVISION,
            or_(
                Job.account_id == account.id,
                Job.params["account_id"].as_integer() == account.id,
                Job.result["account_id"].as_integer() == account.id,
            ),
        )
        .exists()
    )
    if db.scalar(select(unfinished_provisioning)):
        raise OrderConflict(
            "Finish provisioning the original hosting order before approving this upgrade."
        )
    plan = db.get(Plan, order.plan_id) if order.plan_id is not None else None
    if (
        account.lifecycle_status != "active"
        or plan is None
        or not _eligible_upgrade(
            plan, current, account.provisioned_disk_mb, site_count, database_count
        )
        or plans.PlanSnapshot.model_validate(plan)
        != plans.PlanSnapshot.model_validate(order.plan_snapshot)
    ):
        raise OrderConflict(
            "This upgrade is no longer eligible. Reject this order so the client can review new options."
        )

    if account.dedicated_ip is not None and not plan.dedicated_ips:
        raise OrderConflict(
            "The requested plan does not permit the account's dedicated IP."
        )
    # Commit the account, order, and job receipt together.
    account.plan_id = plan.id
    owner = db.get(User, account.owner_user_id)
    if owner is not None and owner.reseller_id is not None:
        previous = resellers.AllocatedCapacity.model_validate(current)
        desired = resellers.AllocatedCapacity.model_validate(plan)
        resellers.remember_applied_capacity(account, previous)
        db.flush()
        try:
            resellers.require_account_capacity(
                db, owner.reseller_id, increases=desired.increases_from(previous)
            )
        except resellers.ResellerConflict as exc:
            raise OrderConflict(str(exc)) from exc
    order.status = "provisioned"
    _record_decision(db, order, "order.upgrade_approve", note, user_id, ip)
    audit(
        db,
        "account.update",
        f"account:{account.id}",
        user_id=user_id,
        ip=ip,
        details={"previous_plan_id": current.id, "plan_id": plan.id},
    )
    _queue_notice(db, order, "order_approved")
    job = Job(
        kind="order.upgrade",
        params={"order_id": order.id},
        account_id=account.id,
        status="ok",
        result={"account_id": account.id},
        finished_at=auth.utcnow(),
    )
    db.add(job)
    db.flush()
    audit(db, "job.ok", f"job:{job.id}", user_id=user_id, ip=ip)
    return job, current.max_db_user_connections != plan.max_db_user_connections


def _require_order_payment(
    db: Session, order: Order, settings: Settings
) -> BillingInvoice | None:
    from lpanel.services import billing_ledger

    invoice = billing.order_invoice(db, order)
    if order.billing_closing_at is not None:
        raise OrderConflict("This order is awaiting rejection.")
    if invoice is not None:
        if invoice.cancel_requested_at is not None or invoice.paid_needs_refund:
            raise OrderConflict("This order's payment requires billing review.")
        if billing.status(invoice) != "paid":
            raise OrderConflict("The order's invoice must be paid before approval.")
        if billing_ledger.net_paid(db, invoice) < invoice.total_cents:
            raise OrderConflict(
                "The order's payment was refunded and requires billing review."
            )
        if invoice.test_mode != settings.stripe_test_mode:
            raise OrderConflict("The order was paid in a different billing mode.")
    return invoice


def approve(
    db: Session,
    order_id: int,
    revision: int,
    note: str | None,
    user_id: int | None,
    ip: str | None,
    *,
    settings: Settings,
    agent: AgentClient,
    database_path: Path,
    primary_domain: str | None = None,
    authorize_provisioning: Callable[[], None],
    automatic_payment: bool = False,
) -> Job:
    with db.begin():
        upgrade_account_id = db.scalar(
            select(Order.upgrade_account_id).where(Order.id == order_id)
        )
    with (
        hosted_config.lock(db, database_path, rebuild=True)
        if upgrade_account_id is not None
        else nullcontext()
    ):
        with write_transaction(db):
            order = _reviewed_order(db, order_id, revision)
            if order.status not in ("pending", "failed"):
                raise OrderConflict("This order has already been decided.")
            invoice = _require_order_payment(db, order, settings)
            if automatic_payment and (
                invoice is None
                or not invoice.auto_approve
                or order.status != "pending"
                or billing.policy(db).require_approval
                or not billing.verified_domain(invoice, auth.utcnow())
            ):
                raise OrderConflict("This order is not awaiting automatic approval.")
            if automatic_payment:
                try:
                    available_primary_domain(
                        db, order.user_id, order.primary_domain, settings
                    )
                except (sites.SiteConflict, sites.SiteValidationError) as exc:
                    raise OrderConflict(str(exc)) from None
                audit(db, "billing.order_queued", f"order:{order.id}")
            if primary_domain is not None and (
                order.status != "failed" or order.upgrade_account_id is not None
            ):
                raise OrderConflict(
                    "Only a failed hosting order's domain can be edited."
                )
            user = _confirmed_client(db, order)
            if order.plan_id is None:
                raise OrderConflict("The order's plan no longer exists.")
            if order.upgrade_account_id is None:
                authorize_provisioning()
                if invoice is not None:
                    invoice.auto_approve = False
                return _approve_hosting(
                    db, order, user, note, user_id, ip, settings, primary_domain
                )
            job, limit_changed = _approve_upgrade(db, order, note, user_id, ip)
        if limit_changed:
            accounts.apply_database_connection_limits(
                db, agent, Account.id == job.account_id
            )
    return job


def _cli_actor_id(db: Session) -> int:
    # Earlier workers require a real user FK and a string IP. This reserved
    # username cannot be created or reset through the admin CLI.
    actor = db.scalar(select(User).where(User.username == CLI_ACTOR_USERNAME))
    if actor is None:
        actor = User(
            username=CLI_ACTOR_USERNAME,
            name="LUDOM PANEL CLI",
            role="admin",
            status="disabled",
            password_hash="!",
        )
        db.add(actor)
        db.flush()
        audit(db, "user.create_system_actor", f"user:{actor.id}")
    return actor.id


def _approve_hosting(
    db: Session,
    order: Order,
    user: User,
    note: str | None,
    user_id: int | None,
    ip: str | None,
    settings: Settings,
    primary_domain: str | None,
) -> Job:
    assert user.email is not None
    details: dict[str, object] | None = None
    approver_id = _cli_actor_id(db) if user_id is None else user_id
    job_ip = CLI_ACTOR_IP if ip is None else ip
    if order.status == "failed":
        request = _failed_request(db, order).model_copy(
            update={"approver_id": approver_id, "ip": job_ip}
        )
        if primary_domain is not None:
            if not _can_abandon_provisioning(db, request):
                raise OrderConflict(
                    "Resume provisioning with the original domain to reconcile the account."
                )
            domain = available_primary_domain(
                db, order.user_id, primary_domain, settings
            )
            details = {
                "previous_domain": order.primary_domain,
                "primary_domain": domain,
            }
            order.primary_domain = domain
        action = "order.retry"
        if note is None:
            note = order.admin_note
    else:
        request = ProvisionRequest(
            order_id=order.id,
            approver_id=approver_id,
            ip=job_ip,
            username=_account_name(db, user.email, settings),
        )
        action = "order.approve"
    order.status = "approved"
    order.provision_error = None
    _record_decision(db, order, action, note, user_id, ip, details=details)
    return jobs.enqueue(
        db,
        PROVISION,
        request.model_dump(),
        user_id=user_id,
        ip=ip,
        audit_details={"order_id": order.id, "username": request.username},
    )


def _failed_request(db: Session, order: Order) -> ProvisionRequest:
    newer_order = select(Order.id).where(
        Order.user_id == order.user_id,
        Order.upgrade_account_id.is_(None),
        Order.id > order.id,
    )
    if db.scalar(newer_order.limit(1)) is not None:
        raise OrderConflict("A newer hosting order has replaced this order.")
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
    return request.model_copy(update={"account_id": account_id})


def _can_abandon_provisioning(db: Session, request: ProvisionRequest) -> bool:
    return (
        request.account_id is None
        and db.get(PendingAccountCreate, request.username) is None
        and db.scalar(select(Account.id).where(Account.username == request.username))
        is None
    )


def failed_retry_mode(db: Session, order: Order) -> Literal["edit", "resume"] | None:
    if order.status != "failed" or order.upgrade_account_id is not None:
        return None
    try:
        request = _failed_request(db, order)
    except OrderConflict:
        return None
    return "edit" if _can_abandon_provisioning(db, request) else "resume"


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
        if order.status == "failed" and order.upgrade_account_id is None:
            if not _can_abandon_provisioning(db, _failed_request(db, order)):
                raise OrderConflict(
                    "Resume provisioning to reconcile the account before rejecting this order."
                )
        elif order.status != "pending":
            raise OrderConflict("This order has already been decided.")
        invoice = billing.order_invoice(db, order)
        waiting_for_checkout = invoice is not None and (
            checkout_attempts.active(db, invoice.id) is not None
            or billing.paypal_blocks_payment(db, invoice)
        )
        if order.billing_closing_at is None:
            closing_at = auth.utcnow()
            if invoice is not None and invoice.cancel_requested_at is None:
                invoice.cancel_requested_at = closing_at
            if waiting_for_checkout:
                # Keep the reviewed revision so the same reject request can be
                # retried after Checkout settles. This write only closes billing.
                db.execute(
                    update(Order)
                    .where(Order.id == order.id)
                    .values(billing_closing_at=closing_at)
                )
                audit(
                    db,
                    "order.reject_requested",
                    f"order:{order.id}",
                    user_id=user_id,
                    ip=ip,
                )
            else:
                order.billing_closing_at = closing_at
        if not waiting_for_checkout:
            if invoice is not None:
                if billing.status(invoice) == "unpaid":
                    billing.void_invoice(db, invoice, user_id, ip)
                invoice.auto_approve = False
            order.status = "rejected"
            _record_decision(db, order, "order.reject", note, user_id, ip)
            _queue_notice(db, order, "order_rejected")
    if waiting_for_checkout:
        raise OrderConflict(
            "Wait for the customer's open Stripe checkout to settle or expire."
        )


def _queue_notice(db: Session, order: Order, template: str) -> None:
    user = db.get(User, order.user_id)
    if user is not None and user.email:
        db.add(
            OutboxEmail(
                to=user.email,
                template=template,
                context={
                    "name": user.name,
                    "primary_domain": order.primary_domain,
                    "upgrade_account_id": order.upgrade_account_id,
                    "plan_name": order.plan_snapshot["name"],
                },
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
            invoice = billing.order_invoice(db, order)
            if invoice is not None and isinstance(result, dict):
                account_id = result.get("account_id")
                if type(account_id) is int:
                    billing.start_order_schedule(db, invoice, account_id)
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


def _invalid_provision_job(job: Job, settings: Settings) -> jobs.JobOutcome:
    def persist(db: Session) -> bool:
        params = job.params if isinstance(job.params, dict) else {}
        enqueued = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "job.enqueue", AuditLog.target == f"job:{job.id}"
            )
        )
        intent = enqueued.details if enqueued is not None else {}
        order_id = intent.get("order_id")
        if order_id is None and enqueued is not None:
            # Legacy approvals logged their decision immediately before enqueue
            # in the same SQLite write transaction.
            decision = db.scalar(
                select(AuditLog)
                .where(AuditLog.id < enqueued.id)
                .order_by(AuditLog.id.desc())
                .limit(1)
            )
            if decision is not None and decision.action in (
                "order.approve",
                "order.retry",
            ):
                match = re.fullmatch(r"order:([0-9]{1,19})", decision.target)
                if match is not None:
                    order_id = int(match[1])
        if order_id is None:
            order_id = params.get("order_id")
        if type(order_id) is not int or not 0 < order_id <= 2**63 - 1:
            return True
        order = db.get(Order, order_id)
        if (
            order is None
            or order.status != "approved"
            or order.upgrade_account_id is not None
        ):
            return True

        order.status = "failed"
        order.provision_error = INVALID_PROVISION_REQUEST
        audit(db, "order.failed", f"order:{order.id}", details={"job_id": job.id})

        # Restore retry metadata from the enqueue record and the account
        # reservation. The worker never dispatches the damaged request.
        account = (
            db.get(Account, job.account_id) if job.account_id is not None else None
        )
        username = intent.get("username") or params.get("username")
        if account is not None and (account.owner_user_id, account.plan_id) == (
            order.user_id,
            order.plan_id,
        ):
            username = account.username
            account_id = account.id
        else:
            account_id = None
            if not isinstance(username, str) or not re.fullmatch(
                accounts.USERNAME_PATTERN, username
            ):
                # A legacy record can lose its only copy of the username. Only
                # start afresh if there is no potentially related reservation.
                if (
                    db.scalar(
                        select(PendingAccountCreate.account_id)
                        .where(
                            PendingAccountCreate.owner_user_id == order.user_id,
                            PendingAccountCreate.plan_id == order.plan_id,
                        )
                        .limit(1)
                    )
                    is not None
                ):
                    return True
                user = db.get(User, order.user_id)
                if user is None or user.email is None:
                    return True
                username = _account_name(db, user.email, settings)
            pending = db.get(PendingAccountCreate, username)
            if pending is not None:
                if (pending.owner_user_id, pending.plan_id) != (
                    order.user_id,
                    order.plan_id,
                ):
                    return True
                account_id = pending.account_id
        stored_job = db.get_one(Job, job.id)
        if stored_job.account_id != account_id:
            stored_job.account_id = None
        approver_id = enqueued.user_id if enqueued is not None else None
        stored_job.params = ProvisionRequest(
            order_id=order.id,
            username=username,
            account_id=account_id,
            approver_id=approver_id if approver_id is not None else _cli_actor_id(db),
            ip=enqueued.ip if enqueued is not None and enqueued.ip else CLI_ACTOR_IP,
        ).model_dump()
        return True

    return jobs.JobOutcome(error=INVALID_PROVISION_REQUEST, persist=persist)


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
    try:
        request = ProvisionRequest.model_validate(job.params)
    except ValidationError:
        return _invalid_provision_job(job, settings)
    result: dict[str, object] = {"username": request.username}
    stage = "Provisioning preflight"
    try:
        _require_provisioning_license(licensing)
        with Session(engine, expire_on_commit=False) as db:
            with db.begin():
                if (
                    request.approver_id is not None
                    and db.get(User, request.approver_id) is None
                ):
                    return _invalid_provision_job(job, settings)
                order = db.get(Order, request.order_id)
                if order is None or order.status != "approved":
                    return _invalid_provision_job(job, settings)
                _require_order_payment(db, order, settings)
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
                with db.begin():
                    allowed = php_policy.for_plan(db, plan, info.php_versions or [])
                php = php_policy.default_for(plan, allowed, info.php_default)
                if php is None:
                    raise OrderConflict(
                        "No PHP version is available on the order's plan."
                    )

            stage = "Account creation"

            def authorize_creation() -> None:
                current = db.get_one(Order, request.order_id, populate_existing=True)
                if current.status != "approved":
                    raise OrderConflict("This order is no longer approved.")
                _require_order_payment(db, current, settings)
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
                authorize_creation=authorize_creation,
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


def _recover(engine: Engine, settings: Settings, job: Job) -> jobs.JobOutcome:
    try:
        request = ProvisionRequest.model_validate(job.params)
    except ValidationError:
        return _invalid_provision_job(job, settings)
    result: dict[str, object] = {"username": request.username}
    with Session(engine) as db:
        if (
            request.approver_id is not None
            and db.get(User, request.approver_id) is None
        ):
            return _invalid_provision_job(job, settings)
        order = db.get(Order, request.order_id)
        if order is None or order.status != "approved":
            return _invalid_provision_job(job, settings)
        if job.account_id is not None:
            result["account_id"] = job.account_id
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


async def recover(engine: Engine, settings: Settings, job: Job) -> jobs.JobOutcome:
    return await jobs.run_db_operation(_recover, engine, settings, job)
