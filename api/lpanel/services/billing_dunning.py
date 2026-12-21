"""Queue reminder emails and reconcile account access from live renewal debt."""

import logging
from datetime import date, timedelta
from pathlib import Path

from sqlalchemy import Select, and_, case, literal, or_, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    BillingInvoice,
    BillingReminder,
    OutboxEmail,
    Plan,
    User,
)
from lpanel.services import accounts, billing
from lpanel.services.audit import audit

logger = logging.getLogger(__name__)
BATCH = 20


def _outstanding() -> Select[tuple[BillingInvoice]]:
    return select(BillingInvoice).where(
        BillingInvoice.test_mode.is_(False),
        BillingInvoice.renewal_due_on.is_not(None),
        BillingInvoice.paid_at.is_(None),
        BillingInvoice.voided_at.is_(None),
    )


def _has_payable_debt(
    db: Session, settings: Settings, account: Account, cutoff: date
) -> bool:
    invoices = db.execute(
        _outstanding()
        .with_only_columns(BillingInvoice.total_cents, BillingInvoice.currency)
        .where(
            BillingInvoice.account_id == account.id,
            BillingInvoice.owner_id == account.owner_user_id,
            BillingInvoice.due_on <= cutoff,
        )
    )
    return any(
        billing.payment_method_available(settings, total_cents, currency)
        for total_cents, currency in invoices
    )


def _eligible(account: Account, owner: User | None, plan: Plan | None) -> bool:
    return (
        not account.deletion_pending
        and account.billing_cancel_requested_at is None
        and owner is not None
        and owner.role == "client"
        and owner.reseller_id is None
        and plan is not None
        and plan.reseller_id is None
    )


def notice_pending(db: Session, invoice_id: int, address: str) -> bool:
    invoice = db.get(BillingInvoice, invoice_id)
    if (
        invoice is None
        or invoice.test_mode
        or invoice.paid_at is not None
        or invoice.voided_at is not None
        or not billing.policy(db).reminders_enabled
        or not billing.policy(db).enabled
        or not billing.payment_source_available(db, invoice)
    ):
        return False
    owner = db.get(User, invoice.owner_id)
    return (
        owner is not None
        and owner.status == "active"
        and owner.reseller_id is None
        and owner.email == address
    )


def queue_reminders(db: Session, settings: Settings, today: date) -> None:
    if settings.stripe_test_mode or not settings.panel_domain:
        return
    with db.begin():
        rules = billing.policy(db)
        if not rules.enabled or not rules.reminders_enabled:
            return
    with write_transaction(db):
        rules = billing.policy(db)
        if not rules.enabled or not rules.reminders_enabled:
            return
        phase = case(
            (BillingInvoice.due_on > today, "before"),
            (BillingInvoice.due_on == today, "due"),
            else_="overdue",
        )
        handled = (
            select(BillingReminder.invoice_id)
            .where(
                BillingReminder.invoice_id == BillingInvoice.id,
                BillingReminder.phase == phase,
            )
            .exists()
        )
        reminders = db.execute(
            _outstanding()
            .add_columns(User, phase)
            .join(Account, Account.id == BillingInvoice.account_id)
            .join(Plan, Plan.id == Account.plan_id)
            .join(User, User.id == Account.owner_user_id)
            .where(
                Account.deletion_pending.is_(False),
                Account.billing_cancel_requested_at.is_(None),
                Plan.reseller_id.is_(None),
                User.reseller_id.is_(None),
                User.role == "client",
                User.id == BillingInvoice.owner_id,
                User.status == "active",
                User.email.is_not(None),
                BillingInvoice.cancel_requested_at.is_(None),
                BillingInvoice.due_on
                >= today - timedelta(days=max(7, rules.grace_days)),
                or_(
                    BillingInvoice.due_on.between(today, today + timedelta(days=7)),
                    BillingInvoice.due_on
                    <= today - timedelta(days=min(3, rules.grace_days)),
                ),
                ~handled,
            )
            .order_by(BillingInvoice.due_on, BillingInvoice.id)
            .limit(BATCH)
        ).all()
        for invoice, owner, reminder in reminders:
            if owner.email is None:
                continue
            db.add(BillingReminder(invoice_id=invoice.id, phase=reminder))
            db.add(
                OutboxEmail(
                    to=owner.email,
                    template="billing_reminder",
                    context={
                        "invoice_id": invoice.id,
                        "invoice_number": billing.invoice_number(invoice),
                        "name": owner.name,
                        "due_on": invoice.due_on.isoformat(),
                        "phase": reminder,
                    },
                )
            )
            audit(
                db,
                "billing.reminder_queued",
                f"invoice:{invoice.id}",
                details={"phase": reminder},
            )


def reconcile(
    db: Session,
    agent: AgentClient,
    settings: Settings,
    database_path: Path,
    today: date,
    after_id: int,
) -> int:
    with db.begin():
        rules = billing.policy(db)
        new_suspensions = (
            not settings.stripe_test_mode
            and rules.enabled
            and rules.suspend_overdue
            and rules.suspension_enabled_on is not None
        )
        debt = (
            _outstanding()
            .where(
                BillingInvoice.account_id == Account.id,
                BillingInvoice.owner_id == Account.owner_user_id,
                BillingInvoice.due_on <= today - timedelta(days=rules.grace_days),
            )
            .exists()
        )
        candidates = db.scalars(
            select(Account.id)
            .where(
                Account.id > after_id,
                Account.deletion_pending.is_(False),
                Account.billing_cancel_requested_at.is_(None),
                or_(
                    Account.billing_suspension.is_not(None),
                    and_(literal(new_suspensions), Account.status == "active", debt),
                ),
            )
            .order_by(Account.id)
            .limit(BATCH)
        ).all()

    def decide(session: Session, account: Account) -> bool | None:
        rules = billing.policy(session)
        owned = account.billing_suspension is not None
        if not _eligible(
            account,
            session.get(User, account.owner_user_id),
            session.get(Plan, account.plan_id),
        ):
            return None
        debt = _has_payable_debt(
            session, settings, account, today - timedelta(days=rules.grace_days)
        )
        if owned and not debt:
            return False
        if (
            debt
            and not settings.stripe_test_mode
            and rules.enabled
            and rules.suspend_overdue
            and rules.suspension_enabled_on is not None
            and today >= rules.suspension_enabled_on + timedelta(days=rules.grace_days)
            and account.billing_suspension != "suspended"
            and (owned or account.status == "active")
        ):
            return True
        return None

    for account_id in candidates:
        try:
            accounts.reconcile_billing_suspension(
                db, agent, account_id, database_path, decide
            )
        except (
            AgentError,
            accounts.AccountConflict,
            accounts.AccountNotFound,
            OSError,
        ):
            logger.warning(
                "Could not reconcile billing suspension for account %s", account_id
            )
    return candidates[-1] if len(candidates) == BATCH else 0
