import calendar
from datetime import date, datetime, timedelta
from secrets import token_hex
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Select, or_, select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    BillingInvoice,
    BillingSchedule,
    Job,
    Order,
    Plan,
    Setting,
    User,
)
from lpanel.services import auth, site_settings, stripe
from lpanel.services.audit import audit

POLICY_KEY = "billing_policy"
RENEWAL_NOTICE = timedelta(days=30)
DOMAIN_PROOF_AGE = timedelta(hours=24)
DOMAIN_RECORD_PREFIX = "_lpanel-order."
SCHEDULE_BATCH = 50
InvoiceStatus = Literal["paid", "unpaid", "void"]
type InvoiceSource = Order | BillingSchedule


class BillingPolicyInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    enabled: bool
    tax_basis_points: int = Field(ge=0, le=10_000)
    require_approval: bool


class BillingPolicy(BillingPolicyInput):
    enabled_since: date | None = None


def policy(db: Session) -> BillingPolicy:
    row = db.get(Setting, POLICY_KEY)
    if row is None:
        return BillingPolicy(enabled=False, tax_basis_points=0, require_approval=True)
    return BillingPolicy.model_validate(row.value, strict=False)


def save_policy(
    db: Session, data: BillingPolicyInput, user_id: int, ip: str
) -> BillingPolicy:
    with write_transaction(db):
        enabled_since = policy(db).enabled_since
        if data.enabled and enabled_since is None:
            enabled_since = auth.utcnow().date()
        result = BillingPolicy(**data.model_dump(), enabled_since=enabled_since)
        value = result.model_dump(mode="json")
        db.merge(Setting(key=POLICY_KEY, value=value))
        audit(db, "billing.settings", POLICY_KEY, user_id=user_id, ip=ip, details=value)
    return result


def period_end(start: date, period: str, anchor_day: int) -> date:
    month_index = start.year * 12 + start.month - 1 + (1 if period == "monthly" else 12)
    year, month_index = divmod(month_index, 12)
    month = month_index + 1
    return date(year, month, min(anchor_day, calendar.monthrange(year, month)[1]))


def invoice_number(invoice: BillingInvoice) -> str:
    return f"INV-{invoice.id:08d}"


def status(invoice: BillingInvoice) -> InvoiceStatus:
    if invoice.paid_at is not None:
        return "paid"
    return "void" if invoice.voided_at is not None else "unpaid"


def order_invoice(db: Session, order: Order) -> BillingInvoice | None:
    return db.scalar(
        select(BillingInvoice).where(
            BillingInvoice.order_id == order.id, BillingInvoice.voided_at.is_(None)
        )
    )


def payment_source_available(
    db: Session, invoice: BillingInvoice, *, allow_invoice_closing: bool = False
) -> bool:
    if invoice.cancel_requested_at is not None and not allow_invoice_closing:
        return False
    if invoice.order_id is not None:
        order = db.get(Order, invoice.order_id, populate_existing=True)
        return (
            order is not None
            and order.user_id == invoice.owner_id
            and order.status == "pending"
            and order.plan_id is not None
            and order.billing_closing_at is None
        )
    account = (
        db.get(Account, invoice.account_id, populate_existing=True)
        if invoice.account_id is not None
        else None
    )
    return (
        invoice.renewal_due_on is not None
        and account is not None
        and account.owner_user_id == invoice.owner_id
        and not account.deletion_pending
        and account.billing_cancel_requested_at is None
    )


def unpaid_renewals(account_id: int) -> Select[tuple[BillingInvoice]]:
    return select(BillingInvoice).where(
        BillingInvoice.account_id == account_id,
        BillingInvoice.renewal_due_on.is_not(None),
        BillingInvoice.paid_at.is_(None),
        BillingInvoice.voided_at.is_(None),
    )


def invoice_tax(subtotal_cents: int, currency: str, tax_basis_points: int) -> int:
    stripe.stripe_amount(subtotal_cents, currency)
    tax_unit = stripe.currency_rules(currency).price_step
    scale = tax_unit * 10_000
    tax = ((subtotal_cents * tax_basis_points + scale // 2) // scale) * tax_unit
    stripe.checkout_amount(subtotal_cents + tax, currency)
    return tax


def _issue(
    db: Session,
    settings: Settings,
    rules: BillingPolicy,
    owner: User,
    source: InvoiceSource,
    *,
    plan_name: str,
    subtotal_cents: int,
    currency: str,
    period: str,
    start: date,
    end: date | None,
    now: datetime,
) -> None:
    assert owner.email is not None
    renewal = isinstance(source, BillingSchedule)
    tax_cents = invoice_tax(subtotal_cents, currency, rules.tax_basis_points)
    invoice = BillingInvoice(
        owner_id=owner.id,
        account_id=source.account_id if isinstance(source, BillingSchedule) else None,
        order_id=source.id if isinstance(source, Order) else None,
        domain_token=None if renewal else token_hex(24),
        issuer_name=site_settings.read_public_settings(db, settings).brand_name,
        customer_name=owner.name,
        customer_email=owner.email,
        description=plan_name,
        currency=currency,
        subtotal_cents=subtotal_cents,
        tax_basis_points=rules.tax_basis_points,
        tax_cents=tax_cents,
        total_cents=subtotal_cents + tax_cents,
        issued_at=now,
        due_on=start,
        billing_period=period,
        period_start=start if renewal else None,
        period_end=end,
        renewal_due_on=start if renewal else None,
        test_mode=settings.stripe_test_mode,
    )
    db.add(invoice)
    db.flush()
    audit(
        db,
        "billing.invoice_issued",
        f"invoice:{invoice.id}",
        details={"order_id": invoice.order_id, "account_id": invoice.account_id},
    )


def issue_order_invoice(
    db: Session, settings: Settings, order: Order, owner: User
) -> None:
    if order.upgrade_account_id is not None or owner.reseller_id is not None:
        return
    rules = policy(db)
    if not rules.enabled:
        return
    terms = order.plan_snapshot
    price = terms["price_cents"]
    if not isinstance(price, int) or price <= 0:
        return
    now = auth.utcnow()
    _issue(
        db,
        settings,
        rules,
        owner,
        order,
        plan_name=str(terms["name"]),
        subtotal_cents=price,
        currency=str(terms["currency"]),
        period=str(terms["period"]),
        start=now.date(),
        end=None,
        now=now,
    )


def void_invoice(
    db: Session, invoice: BillingInvoice, actor_id: int | None, ip: str | None
) -> None:
    invoice.voided_at = auth.utcnow()
    audit(
        db, "billing.invoice_voided", f"invoice:{invoice.id}", user_id=actor_id, ip=ip
    )


def start_order_schedule(db: Session, invoice: BillingInvoice, account_id: int) -> None:
    account = db.get(Account, account_id)
    if account is None or account.owner_user_id != invoice.owner_id:
        return
    start = auth.utcnow().date()
    end = period_end(start, invoice.billing_period, start.day)
    invoice.account_id = account_id
    invoice.period_start = start
    invoice.period_end = end
    db.merge(
        BillingSchedule(
            account_id=account_id,
            anchor_day=start.day,
            next_due_on=end,
        )
    )


def verified_domain(invoice: BillingInvoice, now: datetime) -> bool:
    return (
        invoice.domain_verified_at is not None
        and invoice.domain_verified_at > now - DOMAIN_PROOF_AGE
    )


def _billable_accounts() -> Select[tuple[Account, Plan, User]]:
    return (
        select(Account, Plan, User)
        .join(Plan, Plan.id == Account.plan_id)
        .join(User, User.id == Account.owner_user_id)
        .where(
            Account.deletion_pending.is_(False),
            Account.billing_cancel_requested_at.is_(None),
            User.role == "client",
            User.reseller_id.is_(None),
            Plan.reseller_id.is_(None),
        )
    )


def _first_due(account: Account, plan: Plan, enabled_since: date) -> date:
    anchor = account.created_at.date()
    cutoff = max(anchor, enabled_since)
    # Jump near the activation date for long-standing accounts, preserving the
    # original day and (for yearly plans) month.
    year = cutoff.year
    month = cutoff.month if plan.period == "monthly" else anchor.month
    first = date(year, month, min(anchor.day, calendar.monthrange(year, month)[1]))
    return first if first > cutoff else period_end(first, plan.period, anchor.day)


def generate_renewals(
    db: Session, settings: Settings, now: datetime, after_account_id: int = 0
) -> int:
    # Avoid acquiring a write lock every time a disabled panel polls.
    with db.begin():
        if not policy(db).enabled:
            return 0
    with write_transaction(db):
        rules = policy(db)
        if not rules.enabled or rules.enabled_since is None:
            return 0
        new_accounts = db.execute(
            _billable_accounts()
            .outerjoin(BillingSchedule, BillingSchedule.account_id == Account.id)
            .where(
                BillingSchedule.account_id.is_(None),
                ~select(Job.id)
                .join(Order, Order.id == Job.params["order_id"].as_integer())
                .where(
                    Order.user_id == Account.owner_user_id,
                    Order.upgrade_account_id.is_(None),
                    Job.kind == "order.provision",
                    Order.status.in_(("approved", "failed")),
                    or_(
                        Job.account_id == Account.id,
                        Job.params["account_id"].as_integer() == Account.id,
                        Job.result["account_id"].as_integer() == Account.id,
                    ),
                )
                .exists(),
            )
            .order_by(Account.id)
            .limit(SCHEDULE_BATCH)
        ).all()
        for account, plan, _owner in new_accounts:
            db.add(
                BillingSchedule(
                    account_id=account.id,
                    anchor_day=account.created_at.day,
                    next_due_on=_first_due(account, plan, rules.enabled_since),
                )
            )
        db.flush()
        due = db.execute(
            _billable_accounts()
            .add_columns(BillingSchedule)
            .join(BillingSchedule, BillingSchedule.account_id == Account.id)
            .where(
                BillingSchedule.next_due_on <= now.date() + RENEWAL_NOTICE,
                Account.id > after_account_id,
            )
            .order_by(Account.id)
            .limit(SCHEDULE_BATCH)
        ).all()
        for _account, plan, owner, schedule in due:
            start = schedule.next_due_on
            end = period_end(start, plan.period, schedule.anchor_day)
            if plan.price_cents > 0:
                try:
                    _issue(
                        db,
                        settings,
                        rules,
                        owner,
                        schedule,
                        plan_name=plan.name,
                        subtotal_cents=plan.price_cents,
                        currency=plan.currency,
                        period=plan.period,
                        start=start,
                        end=end,
                        now=now,
                    )
                except stripe.StripeError:
                    # Keep the due date. Admin Billing lists every incompatible plan.
                    continue
            schedule.next_due_on = end
        # Retry invalid terms on the next pass without starving later accounts.
        return due[-1][0].id if len(due) == SCHEDULE_BATCH else 0


class PlanWarning(BaseModel):
    plan_name: str
    message: str


def plan_warnings(db: Session) -> list[PlanWarning]:
    rules = policy(db)
    if not rules.enabled:
        return []
    warnings = []
    for plan in db.scalars(
        select(Plan)
        .where(Plan.reseller_id.is_(None), Plan.price_cents > 0)
        .order_by(Plan.id)
    ):
        try:
            invoice_tax(plan.price_cents, plan.currency, rules.tax_basis_points)
        except stripe.StripeError as exc:
            warnings.append(PlanWarning(plan_name=plan.name, message=str(exc)))
    return warnings


class CurrencyTotals(BaseModel):
    currency: str
    test_mode: bool
    revenue_cents: str
    unpaid_cents: str
    upcoming_cents: str


def dashboard(db: Session, today: date) -> list[CurrencyTotals]:
    # SQLite SUM over integer cents is exact until overflowing 64 bits. Sum
    # decimal strings in Python so even large historical balances stay exact.
    rows = db.execute(
        select(
            BillingInvoice.currency,
            BillingInvoice.test_mode,
            BillingInvoice.total_cents,
            BillingInvoice.paid_at,
            BillingInvoice.due_on,
        ).where(
            or_(BillingInvoice.voided_at.is_(None), BillingInvoice.paid_at.is_not(None))
        )
    )
    totals: dict[tuple[str, bool], list[int]] = {}
    for currency, test_mode, cents, paid_at, due_on in rows:
        amounts = totals.setdefault((currency, test_mode), [0, 0, 0])
        if paid_at is not None:
            amounts[0] += cents
        else:
            amounts[1] += cents
            if today < due_on <= today + RENEWAL_NOTICE:
                amounts[2] += cents
    return [
        CurrencyTotals(
            currency=currency,
            test_mode=test_mode,
            revenue_cents=str(revenue),
            unpaid_cents=str(unpaid),
            upcoming_cents=str(upcoming),
        )
        for (currency, test_mode), (revenue, unpaid, upcoming) in sorted(totals.items())
    ]
