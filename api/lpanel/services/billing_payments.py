from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from secrets import token_hex

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import (
    BillingInvoice,
    CheckoutAttempt,
    Order,
    StripeCustomer,
    StripeEvent,
)
from lpanel.services import auth, billing, checkout_attempts, orders, sites, stripe
from lpanel.services.audit import audit


class InvoiceNotFound(Exception):
    pass


class PaymentConflict(Exception):
    pass


@contextmanager
def serialize_checkout(settings: Settings, invoice_id: int) -> Iterator[None]:
    try:
        with checkout_attempts.dispatch_lock(settings, invoice_id):
            yield
    except checkout_attempts.DispatchBusy:
        raise PaymentConflict("A checkout request is already in progress.") from None


class InvoiceCorrection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    currency: str = Field(pattern=r"^[A-Z]{3}$")
    subtotal_cents: int = Field(gt=0, le=2**53 - 1)
    previous_currency: str
    previous_subtotal_cents: int


def owned_invoice(db: Session, invoice_id: int, owner_id: int | None) -> BillingInvoice:
    query = select(BillingInvoice).where(BillingInvoice.id == invoice_id)
    if owner_id is not None:
        query = query.where(BillingInvoice.owner_id == owner_id)
    invoice = db.scalar(query.execution_options(populate_existing=True))
    if invoice is None:
        raise InvoiceNotFound
    return invoice


def correctable(db: Session, invoice: BillingInvoice) -> bool:
    return (
        billing.status(invoice) == "unpaid"
        and billing.payment_source_available(db, invoice, allow_invoice_closing=True)
        and not billing.paypal_blocks_payment(db, invoice)
    )


def correct_invoice(
    db: Session,
    settings: Settings,
    invoice_id: int,
    data: InvoiceCorrection,
    user_id: int,
    ip: str,
) -> None:
    with write_transaction(db):
        invoice = owned_invoice(db, invoice_id, None)
        if not correctable(db, invoice):
            raise PaymentConflict(
                "Only unpaid invoices with an available order or account can be corrected."
            )
        if (invoice.currency, invoice.subtotal_cents) != (
            data.previous_currency,
            data.previous_subtotal_cents,
        ):
            raise PaymentConflict(
                "This invoice changed. Refresh billing and try again."
            )
        tax = billing.payable_invoice_tax(
            db, settings, data.subtotal_cents, data.currency, invoice.tax_basis_points
        )
        waiting = checkout_attempts.active(db, invoice.id) is not None
        if invoice.cancel_requested_at is None:
            invoice.cancel_requested_at = auth.utcnow()
            audit(
                db,
                "billing.invoice_correction_requested",
                f"invoice:{invoice.id}",
                user_id=user_id,
                ip=ip,
            )
        if not waiting:
            billing.void_invoice(db, invoice, user_id, ip)
            db.flush()
            replacement = BillingInvoice(
                owner_id=invoice.owner_id,
                account_id=invoice.account_id,
                order_id=invoice.order_id,
                issuer_name=invoice.issuer_name,
                customer_name=invoice.customer_name,
                customer_email=invoice.customer_email,
                description=invoice.description,
                currency=data.currency,
                subtotal_cents=data.subtotal_cents,
                tax_basis_points=invoice.tax_basis_points,
                tax_cents=tax,
                total_cents=data.subtotal_cents + tax,
                issued_at=auth.utcnow(),
                due_on=invoice.due_on,
                billing_period=invoice.billing_period,
                period_start=invoice.period_start,
                period_end=invoice.period_end,
                renewal_due_on=invoice.renewal_due_on,
                test_mode=invoice.test_mode,
                domain_token=invoice.domain_token,
                domain_verified_at=invoice.domain_verified_at,
                domain_checked_at=invoice.domain_checked_at,
            )
            db.add(replacement)
            db.flush()
            audit(
                db,
                "billing.invoice_corrected",
                f"invoice:{invoice.id}",
                user_id=user_id,
                ip=ip,
                details={"replacement_invoice_id": replacement.id},
            )
            audit(
                db,
                "billing.invoice_issued",
                f"invoice:{replacement.id}",
                user_id=user_id,
                ip=ip,
                details={"replaces_invoice_id": invoice.id},
            )
    if waiting:
        raise PaymentConflict(
            "Invoice correction is pending. Retry after Checkout settles or expires."
        )


def abandon_attempt(
    db: Session, settings: Settings, invoice_id: int, user_id: int, ip: str
) -> None:
    with db.begin():
        owned_invoice(db, invoice_id, None)
    try:
        with (
            checkout_attempts.dispatch_lock(settings, invoice_id),
            write_transaction(db),
        ):
            invoice = owned_invoice(db, invoice_id, None)
            attempt = checkout_attempts.active(db, invoice.id)
            if (
                attempt is None
                or attempt.provider != "stripe"
                or stripe.api_key(settings, attempt.test_mode)
            ):
                raise PaymentConflict(
                    "An unresolved Checkout can only be abandoned when its Stripe API key is unavailable."
                )
            checkout_attempts.settle(
                db,
                attempt,
                "refused",
                user_id=user_id,
                ip=ip,
                reason="Abandoned by an administrator because the Stripe API key is unavailable",
            )
            if invoice.cancel_requested_at is None:
                invoice.cancel_requested_at = auth.utcnow()
                audit(
                    db,
                    "billing.invoice_payment_closed",
                    f"invoice:{invoice.id}",
                    user_id=user_id,
                    ip=ip,
                )

    except checkout_attempts.DispatchBusy:
        raise PaymentConflict("Checkout is already in progress.") from None


def _customer(db: Session, gateway: stripe.Stripe, owner_id: int, ip: str) -> str:
    key = (owner_id, gateway.test_mode)
    with write_transaction(db):
        current = db.get(StripeCustomer, key)
        if current is None:
            current = StripeCustomer(
                owner_id=key[0], test_mode=key[1], request_id=token_hex(16)
            )
            db.add(current)
            audit(
                db,
                "billing.customer_requested",
                f"user:{owner_id}",
                user_id=owner_id,
                ip=ip,
            )
        if current.customer_id is not None:
            return current.customer_id
        request_id = current.request_id
    customer_id = gateway.customer(request_id)
    with write_transaction(db):
        current = db.get(StripeCustomer, key, populate_existing=True)
        if current is None:
            raise PaymentConflict("This customer is no longer available.")
        if current.customer_id is None:
            current.customer_id = customer_id
            audit(
                db,
                "billing.customer_linked",
                f"user:{owner_id}",
                user_id=owner_id,
                ip=ip,
            )
        return current.customer_id


def open_portal(db: Session, settings: Settings, owner_id: int, ip: str) -> str:
    gateway = stripe.Stripe(settings)
    with db.begin():
        if (
            not billing.policy(db).enabled
            and db.scalar(
                select(BillingInvoice.id)
                .where(BillingInvoice.owner_id == owner_id)
                .limit(1)
            )
            is None
        ):
            raise PaymentConflict("Billing is unavailable.")
    url = gateway.portal(_customer(db, gateway, owner_id, ip))
    with write_transaction(db):
        audit(db, "billing.portal_opened", f"user:{owner_id}", user_id=owner_id, ip=ip)
    return url


def require_payable(
    db: Session,
    invoice: BillingInvoice,
    settings: Settings,
) -> int:
    if billing.status(invoice) != "unpaid":
        raise PaymentConflict("This invoice is no longer payable.")
    if invoice.test_mode != settings.stripe_test_mode:
        raise PaymentConflict("This invoice belongs to a different billing mode.")
    if invoice.cancel_requested_at is not None:
        raise PaymentConflict("This invoice is closed to payments.")
    if not billing.payment_source_available(db, invoice):
        raise PaymentConflict(
            "The hosting order or account is unavailable for payment."
        )
    if invoice.order_id is not None:
        order = db.get_one(Order, invoice.order_id)
        try:
            orders.available_primary_domain(
                db, order.user_id, order.primary_domain, settings
            )
        except (
            sites.SiteConflict,
            sites.SiteValidationError,
            orders.OrderConflict,
        ) as exc:
            raise PaymentConflict(str(exc)) from None
    return stripe.checkout_amount(invoice.total_cents, invoice.currency)


def payable(db: Session, invoice: BillingInvoice, settings: Settings) -> bool:
    try:
        require_payable(db, invoice, settings)
        attempt = checkout_attempts.active(db, invoice.id)
        if billing.paypal_blocks_payment(db, invoice) or (
            attempt is not None and attempt.provider != "stripe"
        ):
            return False
    except (PaymentConflict, stripe.StripeError):
        return False
    return True


def open_checkout(
    db: Session,
    settings: Settings,
    owner_id: int,
    invoice_id: int,
    ip: str,
    require_license: Callable[[], None],
) -> str:
    with db.begin():
        owned_invoice(db, invoice_id, owner_id)
    gateway = stripe.Stripe(settings)
    try:
        with checkout_attempts.dispatch_lock(settings, invoice_id):
            return _open_checkout(
                db, gateway, owner_id, invoice_id, ip, require_license
            )
    except checkout_attempts.DispatchBusy:
        raise stripe.StripeUnavailable(
            "Checkout is already in progress. Try again shortly."
        ) from None


def _open_checkout(
    db: Session,
    gateway: stripe.Stripe,
    owner_id: int,
    invoice_id: int,
    ip: str,
    require_license: Callable[[], None],
) -> str:
    with write_transaction(db):
        invoice = owned_invoice(db, invoice_id, owner_id)
        amount = require_payable(db, invoice, gateway.settings)
        if billing.paypal_blocks_payment(db, invoice):
            raise PaymentConflict("A PayPal payment is already in progress.")
        if invoice.order_id is not None:
            require_license()
        now = auth.utcnow()
        attempt = checkout_attempts.active(db, invoice.id)
        new_attempt = attempt is None
        if attempt is None:
            attempt = checkout_attempts.reserve(
                db, invoice, now, gateway.return_url, owner_id, ip
            )
        elif attempt.provider != "stripe":
            raise PaymentConflict("Another checkout is already open for this invoice.")
        elif attempt.session_id is None:
            if now >= attempt.started_at + stripe.CREATE_WINDOW:
                raise stripe.StripeUnavailable(
                    "Stripe is still confirming the previous checkout. Try again later."
                )
            checkout_attempts.retry(db, attempt, owner_id, ip)
        token, started, return_url = (
            attempt.token,
            attempt.started_at,
            attempt.return_url,
        )
        session_id, currency, number = (
            attempt.session_id,
            invoice.currency,
            billing.invoice_number(invoice),
        )

    if session_id is not None:
        session = gateway.retrieve(session_id)
    else:
        try:
            customer_id = _customer(db, gateway, owner_id, ip)
            block: PaymentConflict | stripe.StripeError | None = None
            with write_transaction(db):
                invoice = owned_invoice(db, invoice_id, owner_id)
                try:
                    require_payable(db, invoice, gateway.settings)
                    if auth.utcnow() >= started + stripe.CREATE_WINDOW:
                        raise stripe.StripeUnavailable(
                            "The checkout creation window has ended. Refresh billing and try again."
                        )
                except (PaymentConflict, stripe.StripeError) as exc:
                    block = exc
                    if new_attempt:
                        checkout_attempts.settle(
                            db,
                            db.get_one(CheckoutAttempt, token),
                            "refused",
                            user_id=owner_id,
                            ip=ip,
                            reason="Checkout was blocked before session creation",
                        )
            if block is not None:
                raise block
            session = gateway.checkout(
                invoice_id=invoice_id,
                customer=customer_id,
                currency=currency,
                amount=amount,
                number=number,
                token=token,
                started=started,
                return_url=return_url,
            )
        except stripe.StripeRequestRefused:
            with write_transaction(db):
                attempt = db.get_one(CheckoutAttempt, token)
                if attempt.session_id is None:
                    checkout_attempts.settle(
                        db,
                        attempt,
                        "refused",
                        user_id=owner_id,
                        ip=ip,
                        reason="Stripe refused the checkout request",
                    )
            raise

    can_return_url = False
    with write_transaction(db):
        invoice = owned_invoice(db, invoice_id, owner_id)
        attempt = db.get_one(CheckoutAttempt, token)
        try:
            checkout_attempts.apply_session(
                db, invoice, attempt, session, auth.utcnow(), ip, owner_id
            )
        except stripe.InvalidWebhook as exc:
            raise stripe.StripeUnavailable(
                "Stripe returned a checkout that does not match this invoice."
            ) from exc
        if (
            attempt.outcome is None
            and session.status == "open"
            and session.payment_status == "unpaid"
        ):
            try:
                require_payable(db, invoice, gateway.settings)
            except PaymentConflict:
                pass
            else:
                can_return_url = True
    if can_return_url:
        return stripe.hosted_url(session.url, "checkout.stripe.com")
    if session.status == "expired":
        raise PaymentConflict(
            "The previous checkout expired. Select Pay now again if the invoice is still payable."
        )
    if session.status == "open":
        raise PaymentConflict(
            "The hosting order or account is unavailable for payment."
        )
    raise PaymentConflict(
        "Checkout is complete. Refresh billing to see the payment status."
    )


PAYMENT_EVENTS = {
    "checkout.session.completed",
    "checkout.session.async_payment_succeeded",
    "checkout.session.expired",
}


def receive_event(
    db: Session, event: stripe.WebhookEvent, now: datetime, ip: str
) -> None:
    if event.type not in PAYMENT_EVENTS:
        return
    payload = event.data.get("object")
    metadata = payload.get("metadata") if isinstance(payload, dict) else None
    if not isinstance(metadata, dict) or "lpanel_attempt" not in metadata:
        # Other integrations can send Checkout events to the same endpoint.
        return
    try:
        session = stripe.Stripe.parse_session(payload)
    except stripe.StripeError as exc:
        raise stripe.InvalidWebhook from exc
    token = session.metadata.get("lpanel_attempt")
    if token is None:
        raise stripe.InvalidWebhook
    reference = session.client_reference_id
    if not (reference.isascii() and reference.isdecimal() and len(reference) <= 19):
        raise stripe.InvalidWebhook
    invoice_id = int(reference)
    if not 0 < invoice_id < 2**63 or session.livemode != event.livemode:
        raise stripe.InvalidWebhook
    is_expiration = event.type == "checkout.session.expired"
    if session.status != ("expired" if is_expiration else "complete"):
        raise stripe.InvalidWebhook
    with write_transaction(db):
        if db.get(StripeEvent, event.id) is not None:
            return
        attempt = db.get(CheckoutAttempt, token)
        if attempt is None:
            # Pre-migration expired attempts no longer have a matching token.
            if is_expiration:
                return
            raise stripe.InvalidWebhook
        if attempt.invoice_id != invoice_id:
            raise stripe.InvalidWebhook
        invoice = db.get_one(BillingInvoice, invoice_id)
        checkout_attempts.apply_session(db, invoice, attempt, session, now, ip)
        db.add(StripeEvent(id=event.id, invoice_id=invoice.id, received_at=now))
        audit(
            db,
            "billing.stripe_event_received",
            f"invoice:{invoice.id}",
            ip=ip,
            details={"event_id": event.id, "event_type": event.type},
        )
