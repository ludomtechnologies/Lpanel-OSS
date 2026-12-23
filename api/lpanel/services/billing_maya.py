"""Maya adapters for the shared checkout attempt and invoice ledger."""

import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from threading import Lock
from time import monotonic
from typing import Any

from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import BillingInvoice, CheckoutAttempt, MayaSettings, User
from lpanel.services import (
    auth,
    billing,
    billing_ledger,
    billing_payments,
    checkout_attempts,
    maya,
    maya_settings,
    stripe,
)
from lpanel.services.audit import audit

logger = logging.getLogger(__name__)
RECONCILE_AFTER = timedelta(minutes=3)
_rejections: dict[str, tuple[float, int]] = {}
_rejection_lock = Lock()


def rejected(engine: Engine, reason: str) -> None:
    now = monotonic()
    with _rejection_lock:
        last, suppressed = _rejections.get(reason, (float("-inf"), 0))
        if now - last < 60:
            _rejections[reason] = last, suppressed + 1
            return
        _rejections[reason] = now, 0
    logger.warning(
        "Maya webhook rejected (%s, %s similar rejections suppressed)",
        reason,
        suppressed,
    )
    try:
        with Session(engine) as db, write_transaction(db, busy_timeout_ms=200):
            audit(
                db,
                "billing.maya_webhook_rejected",
                "billing:maya",
                details={"reason": reason, "suppressed": suppressed},
            )
    except SQLAlchemyError:
        logger.warning("Could not audit Maya webhook rejection")


def _require_payable(db: Session, invoice: BillingInvoice, settings: Settings) -> None:
    billing_payments.require_payable(db, invoice, settings)
    owner = db.get(User, invoice.owner_id)
    if invoice.currency != "PHP":
        raise billing_payments.PaymentConflict("Maya accepts PHP invoices only.")
    if owner is None or owner.status != "active" or owner.reseller_id is not None:
        raise billing_payments.PaymentConflict(
            "Billing for this invoice is unavailable."
        )
    if not maya_settings.configured(db, settings):
        raise billing_payments.PaymentConflict(
            "Maya is unavailable for this billing environment."
        )
    if billing.paypal_blocks_payment(db, invoice):
        raise billing_payments.PaymentConflict(
            "A PayPal payment is already in progress."
        )
    attempt = checkout_attempts.active(db, invoice.id)
    if attempt is not None and attempt.provider != "maya":
        raise billing_payments.PaymentConflict(
            "Another checkout is already open for this invoice."
        )


def can_pay(db: Session, invoice: BillingInvoice, settings: Settings) -> bool:
    if invoice.currency != "PHP" or not maya_settings.configured(db, settings):
        return False
    try:
        _require_payable(db, invoice, settings)
    except (billing_payments.PaymentConflict, stripe.StripeError):
        return False
    attempt = checkout_attempts.active(db, invoice.id)
    return attempt is None or bool(
        attempt.checkout_url
        and auth.utcnow() < attempt.started_at + maya.CHECKOUT_DURATION
    )


def start(
    db: Session,
    settings: Settings,
    owner_id: int,
    invoice_id: int,
    ip: str,
    require_license: Callable[[], None],
) -> str:
    with billing_payments.serialize_checkout(settings, invoice_id):
        with write_transaction(db):
            invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
            _require_payable(db, invoice, settings)
            if invoice.order_id is not None:
                require_license()
            attempt = checkout_attempts.active(db, invoice.id)
            now = auth.utcnow()
            if attempt is not None:
                if (
                    attempt.checkout_url
                    and now < attempt.started_at + maya.CHECKOUT_DURATION
                ):
                    checkout_attempts.retry(db, attempt, owner_id, ip)
                    return maya.checkout_url(attempt.checkout_url, attempt.test_mode)
                raise billing_payments.PaymentConflict(
                    "Maya is still confirming the previous checkout."
                )
            row = db.get_one(MayaSettings, invoice.test_mode)
            gateway = maya_settings.gateway(settings, row)
            return_url = f"https://{settings.panel_domain}/billing?invoice={invoice_id}&payment=maya-return"
            attempt = checkout_attempts.reserve(
                db, invoice, now, return_url, owner_id, ip, provider="maya"
            )
            token = attempt.token
            number, email, total, tax = (
                billing.invoice_number(invoice),
                invoice.customer_email,
                invoice.total_cents,
                invoice.tax_cents,
            )

        try:
            identifier, redirect = gateway.create(
                token, number, email, total, tax, return_url
            )
        except maya.Refused:
            with write_transaction(db):
                checkout_attempts.settle(
                    db,
                    db.get_one(CheckoutAttempt, token),
                    "refused",
                    reason="Maya refused checkout creation",
                )
            raise
        # An ambiguous result leaves the reservation intact for RRN recovery.
        with write_transaction(db):
            attempt = db.get_one(CheckoutAttempt, token)
            _validate_id(db, attempt, identifier)
            checkout_attempts.open_session(db, attempt, identifier, owner_id, ip)
            attempt.checkout_url = redirect
            invoice = db.get_one(BillingInvoice, invoice_id)
            if not billing.payment_source_available(db, invoice):
                # Persist the remote checkout for reconciliation even if the order
                # was closed while Maya was creating it.
                redirect = ""
        if not redirect:
            raise billing_payments.PaymentConflict(
                "This invoice is closed to payments."
            )
        return redirect


def _validate_id(db: Session, attempt: CheckoutAttempt, identifier: str) -> None:
    if (
        attempt.session_id not in (None, identifier)
        or db.scalar(
            select(CheckoutAttempt.token).where(
                CheckoutAttempt.session_id == identifier,
                CheckoutAttempt.token != attempt.token,
            )
        )
        is not None
    ):
        raise maya.InvalidEvent("payment_id")


def _apply(
    db: Session,
    attempt: CheckoutAttempt,
    payment: object,
    *,
    now: datetime,
    identifier: str | None,
    ip: str | None,
) -> None:
    if not isinstance(payment, dict):
        raise maya.InvalidEvent("payment_response")
    payment_id = maya.provider_id(payment.get("id"))
    if identifier is not None and identifier != payment_id:
        raise maya.InvalidEvent("payment_id")
    _validate_id(db, attempt, payment_id)
    if payment.get("requestReferenceNumber") != attempt.token:
        raise maya.InvalidEvent("reference")
    invoice = db.get_one(BillingInvoice, attempt.invoice_id)
    if (
        attempt.test_mode != invoice.test_mode
        or payment.get("currency") != invoice.currency
        or invoice.currency != "PHP"
    ):
        raise maya.InvalidEvent("currency")
    if not maya.amount_matches(payment.get("amount"), invoice.total_cents):
        raise maya.InvalidEvent("amount")
    status = maya.event_status(payment)
    if status not in maya.EVENTS:
        # A provisional result cannot be used to settle or close the invoice.
        if attempt.outcome is None:
            checkout_attempts.open_session(db, attempt, payment_id, None, ip)
        return
    paid = status == maya.SUCCESS
    if payment.get("isPaid") is not paid:
        raise maya.InvalidEvent("is_paid")
    review = checkout_attempts.apply_result(
        db,
        invoice,
        attempt,
        payment_id,
        now,
        paid=paid,
        terminal="expired"
        if status == "PAYMENT_EXPIRED"
        else ("refused" if not paid else None),
        ip=ip,
    )
    if review is not None:
        billing_ledger.add(
            db,
            invoice,
            "payment",
            "maya",
            billing_ledger.BankPayment(
                reference=payment_id,
                amount_cents=str(invoice.total_cents),
                currency=invoice.currency,
            ),
            ip=ip,
            review=review,
        )


def receive(
    engine: Engine,
    settings: Settings,
    test_mode: bool,
    payload: dict[str, Any],
    now: datetime,
    ip: str,
) -> None:
    status = maya.event_status(payload)
    if status not in maya.EVENTS:
        return
    identifier = maya.provider_id(payload.get("id"))
    reference = payload.get("requestReferenceNumber")
    with Session(engine, expire_on_commit=False) as db:
        with db.begin():
            attempt = db.scalar(
                select(CheckoutAttempt).where(
                    CheckoutAttempt.provider == "maya",
                    CheckoutAttempt.session_id == identifier,
                )
            )
            if (
                attempt is None
                and isinstance(reference, str)
                and maya.REFERENCE.fullmatch(reference)
            ):
                # Recover a reserved attempt whose checkout creation reply was lost.
                attempt = db.get(CheckoutAttempt, reference)
            if attempt is None or attempt.provider != "maya":
                return  # The merchant account can also receive other integrations' events.
            if attempt.test_mode != test_mode:
                raise maya.InvalidEvent("mode")
            token = attempt.token
            if reference not in (None, "", token):
                raise maya.InvalidEvent("reference")
        with checkout_attempts.dispatch_lock(settings, attempt.invoice_id):
            with db.begin():
                attempt = db.get_one(CheckoutAttempt, token, populate_existing=True)
                _validate_id(db, attempt, identifier)
                if (
                    attempt.outcome == "paid"
                    or attempt.late_paid_at is not None
                    or (attempt.outcome is not None and status != maya.SUCCESS)
                ):
                    return
                config = db.get(MayaSettings, test_mode)
                if config is None:
                    raise maya.Unavailable(
                        "Maya credentials are unavailable for this environment."
                    )
                client = maya_settings.gateway(settings, config)
            payment = client.payment(identifier)
            if payment is None:
                raise maya.Unavailable("Maya payment is awaiting verification.")
            with write_transaction(db, busy_timeout_ms=500):
                attempt = db.get_one(CheckoutAttempt, token, populate_existing=True)
                _apply(db, attempt, payment, now=now, identifier=identifier, ip=ip)


def recover(engine: Engine, settings: Settings, after_id: int) -> int:
    now = auth.utcnow()
    with Session(engine, expire_on_commit=False) as db:
        with db.begin():
            attempt = db.scalar(
                select(CheckoutAttempt)
                .where(
                    CheckoutAttempt.provider == "maya",
                    CheckoutAttempt.outcome.is_(None),
                    CheckoutAttempt.invoice_id > after_id,
                    CheckoutAttempt.started_at <= now - RECONCILE_AFTER,
                )
                .order_by(CheckoutAttempt.invoice_id)
                .limit(1)
            )
        if attempt is None:
            return 0
        try:
            with checkout_attempts.dispatch_lock(settings, attempt.invoice_id):
                _recover_attempt(db, settings, attempt.token, now)
        except checkout_attempts.DispatchBusy:
            pass
        except (maya.Unavailable, maya.InvalidEvent):
            logger.warning(
                "Could not reconcile Maya checkout for invoice %s", attempt.invoice_id
            )
        return attempt.invoice_id


def _recover_attempt(
    db: Session, settings: Settings, token: str, now: datetime
) -> None:
    with db.begin():
        attempt = db.get_one(CheckoutAttempt, token, populate_existing=True)
        config = db.get(MayaSettings, attempt.test_mode)
        if attempt.outcome is not None or config is None:
            return
        client = maya_settings.gateway(settings, config)
    identifier = attempt.session_id
    payment = client.payment(identifier) if identifier else None
    if payment is None:
        matches = client.by_reference(token)
        if len(matches) > 1 or (matches and not isinstance(matches[0], dict)):
            raise maya.InvalidEvent("reference_lookup")
        if matches:
            payment = matches[0]
    with write_transaction(db):
        attempt = db.get_one(CheckoutAttempt, token, populate_existing=True)
        if payment is not None:
            _apply(db, attempt, payment, now=now, identifier=identifier, ip=None)
        elif now >= attempt.started_at + maya.CHECKOUT_DURATION + maya.SIGNATURE_WINDOW:
            checkout_attempts.settle(
                db,
                attempt,
                "expired" if identifier else "refused",
                reason="Maya did not return a payment after the checkout window",
            )
