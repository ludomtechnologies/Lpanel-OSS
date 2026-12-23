"""Checkout transitions. Call mutations inside a SQLite write transaction."""

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from secrets import token_hex
from typing import Literal

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import db_path, write_transaction
from lpanel.models import BillingInvoice, CheckoutAttempt, StripeCustomer
from lpanel.services import billing, stripe
from lpanel.services.audit import audit

type Outcome = Literal["paid", "expired", "refused"]


class DispatchBusy(Exception):
    pass


@contextmanager
def dispatch_lock(settings: Settings, invoice_id: int) -> Iterator[None]:
    # Serialize POSTs for each invoice without holding SQLite across Stripe I/O.
    path = db_path(settings.db_url).resolve()
    lock = path.with_name(f".{path.name}.checkout-{invoice_id}.lock")
    fd = os.open(lock, os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise DispatchBusy from exc
        yield
    finally:
        os.close(fd)


def active(db: Session, invoice_id: int) -> CheckoutAttempt | None:
    return db.scalar(
        select(CheckoutAttempt).where(
            CheckoutAttempt.invoice_id == invoice_id,
            CheckoutAttempt.outcome.is_(None),
        )
    )


def has_active_renewal(db: Session, account_id: int) -> bool:
    return (
        db.scalar(
            select(CheckoutAttempt.token)
            .join(BillingInvoice, BillingInvoice.id == CheckoutAttempt.invoice_id)
            .where(
                BillingInvoice.account_id == account_id,
                BillingInvoice.renewal_due_on.is_not(None),
                CheckoutAttempt.outcome.is_(None),
            )
            .limit(1)
        )
        is not None
    )


def _audit(
    db: Session,
    attempt: CheckoutAttempt,
    action: str,
    user_id: int | None,
    ip: str | None,
    *,
    reason: str | None = None,
) -> None:
    details: dict[str, object] = {
        "attempt": attempt.token,
        "session_id": attempt.session_id,
        "provider": attempt.provider,
        "test_mode": attempt.test_mode,
        "outcome": attempt.outcome,
    }
    if reason is not None:
        details["reason"] = reason
    audit(
        db,
        action,
        f"invoice:{attempt.invoice_id}",
        user_id=user_id,
        ip=ip,
        details=details,
    )


def reserve(
    db: Session,
    invoice: BillingInvoice,
    now: datetime,
    return_url: str,
    user_id: int,
    ip: str,
    *,
    provider: str = "stripe",
) -> CheckoutAttempt:
    attempt = CheckoutAttempt(
        token=token_hex(16),
        invoice_id=invoice.id,
        started_at=now,
        test_mode=invoice.test_mode,
        return_url=return_url,
        provider=provider,
    )
    db.add(attempt)
    _audit(db, attempt, "billing.checkout_reserved", user_id, ip)
    return attempt


def retry(db: Session, attempt: CheckoutAttempt, user_id: int, ip: str) -> None:
    _audit(db, attempt, "billing.checkout_retried", user_id, ip)


def settle(
    db: Session,
    attempt: CheckoutAttempt,
    outcome: Outcome,
    *,
    user_id: int | None = None,
    ip: str | None = None,
    reason: str | None = None,
) -> None:
    if attempt.outcome is not None:
        return
    attempt.outcome = outcome
    _audit(db, attempt, f"billing.checkout_{outcome}", user_id, ip, reason=reason)


def apply_session(
    db: Session,
    invoice: BillingInvoice,
    attempt: CheckoutAttempt,
    session: stripe.StripeSession,
    now: datetime,
    ip: str | None = None,
    user_id: int | None = None,
) -> None:
    customer = db.get(StripeCustomer, (invoice.owner_id, attempt.test_mode))
    if (
        attempt.provider != "stripe"
        or session.metadata.get("lpanel_attempt") != attempt.token
        or session.client_reference_id != str(invoice.id)
        or customer is None
        or session.customer != customer.customer_id
        or session.livemode == attempt.test_mode
        or not session.id.startswith("cs_live_" if session.livemode else "cs_test_")
        or session.currency != invoice.currency.lower()
        or session.amount_total
        != stripe.stripe_amount(invoice.total_cents, invoice.currency)
        or attempt.session_id not in (None, session.id)
    ):
        raise stripe.InvalidWebhook

    apply_result(
        db,
        invoice,
        attempt,
        session.id,
        now,
        paid=session.status == "complete" and session.payment_status == "paid",
        terminal="expired"
        if session.status == "expired" and session.payment_status == "unpaid"
        else None,
        ip=ip,
        user_id=user_id,
    )


def open_session(
    db: Session,
    attempt: CheckoutAttempt,
    session_id: str,
    user_id: int | None,
    ip: str | None,
) -> None:
    if attempt.session_id is None:
        attempt.session_id = session_id
        _audit(db, attempt, "billing.checkout_opened", user_id, ip)


def apply_result(
    db: Session,
    invoice: BillingInvoice,
    attempt: CheckoutAttempt,
    session_id: str,
    now: datetime,
    *,
    paid: bool,
    terminal: Outcome | None = None,
    ip: str | None = None,
    user_id: int | None = None,
) -> bool | None:
    """Apply a provider-verified result and report whether a new charge needs a refund."""
    if attempt.outcome is not None:
        if paid and attempt.outcome != "paid" and attempt.late_paid_at is None:
            # Preserve the prior outcome when a charge arrives after closing.
            attempt.session_id = session_id
            attempt.late_paid_at = now
            _record_payment(db, invoice, attempt, now, ip, needs_refund=True)
            return True
        return None
    open_session(db, attempt, session_id, user_id, ip)
    if paid:
        settle(db, attempt, "paid", user_id=user_id, ip=ip)
        needs_refund = billing.status(
            invoice
        ) != "unpaid" or not billing.payment_source_available(db, invoice)
        _record_payment(db, invoice, attempt, now, ip, needs_refund=needs_refund)
        return needs_refund
    if terminal is not None:
        settle(db, attempt, terminal, user_id=user_id, ip=ip)
    return None


def _record_payment(
    db: Session,
    invoice: BillingInvoice,
    attempt: CheckoutAttempt,
    now: datetime,
    ip: str | None,
    *,
    needs_refund: bool,
) -> None:
    billing.record_payment(db, invoice, now, needs_refund=needs_refund)
    _audit(
        db,
        attempt,
        "billing.invoice_paid_needs_refund" if needs_refund else "billing.invoice_paid",
        None,
        ip,
    )


def reconcile(engine: Engine, settings: Settings, token: str, now: datetime) -> None:
    with Session(engine, expire_on_commit=False) as db, db.begin():
        attempt = db.get(CheckoutAttempt, token)
        if (
            attempt is None
            or attempt.provider != "stripe"
            or attempt.outcome is not None
        ):
            return
        invoice = db.get_one(BillingInvoice, attempt.invoice_id)
        customer = db.get(StripeCustomer, (invoice.owner_id, attempt.test_mode))
        customer_id = customer.customer_id if customer is not None else None
    if now < attempt.started_at + stripe.CHECKOUT_DURATION + stripe.SIGNATURE_WINDOW:
        return
    gateway = stripe.Stripe(settings, reconcile_mode=attempt.test_mode)
    session: stripe.StripeSession | None
    if attempt.session_id is not None:
        session = gateway.retrieve(attempt.session_id)
    elif customer_id is not None:
        session = gateway.recover(customer_id, attempt.token, attempt.started_at)
    else:
        # Customer IDs are committed before a Checkout POST can be dispatched.
        session = None
    with Session(engine) as db, write_transaction(db):
        current = db.get_one(CheckoutAttempt, token)
        if current.outcome is not None:
            return
        if session is not None:
            apply_session(
                db,
                db.get_one(BillingInvoice, current.invoice_id),
                current,
                session,
                now,
            )
        elif current.session_id is None:
            settle(
                db, current, "refused", reason="No session after the creation window"
            )
