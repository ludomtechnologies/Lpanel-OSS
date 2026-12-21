"""Reserve PayPal activity before making remote calls and reconcile verified receipts."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from secrets import token_hex
from typing import Any

from sqlalchemy import Engine, or_, select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import (
    BillingEntry,
    BillingInvoice,
    PayPalCheckout,
    PayPalEvent,
    User,
)
from lpanel.services import (
    auth,
    billing,
    billing_ledger,
    billing_payments,
    checkout_attempts,
    paypal,
    stripe,
)
from lpanel.services.audit import audit

Conflict = billing_payments.PaymentConflict
CREATE_WINDOW = timedelta(hours=5)


@contextmanager
def dispatch(settings: Settings, invoice_id: int) -> Iterator[None]:
    try:
        with checkout_attempts.dispatch_lock(settings, invoice_id):
            yield
    except checkout_attempts.DispatchBusy:
        raise Conflict("A checkout request is already in progress.") from None


def _attempt(db: Session, invoice_id: int) -> PayPalCheckout | None:
    return db.scalar(
        select(PayPalCheckout).where(
            PayPalCheckout.invoice_id == invoice_id,
            PayPalCheckout.state != "closed",
        )
    )


def _reserved(db: Session, token: str) -> PayPalCheckout:
    # A webhook can commit a new state while the provider request is in flight.
    return db.get_one(PayPalCheckout, token, populate_existing=True)


def can_subscribe(db: Session, invoice: BillingInvoice, settings: Settings) -> bool:
    return billing.subscription(db, invoice.account_id) is None and _can_enroll(
        db, invoice, settings
    )


def _can_enroll(db: Session, invoice: BillingInvoice, settings: Settings) -> bool:
    if (
        not settings.paypal_product_id
        or invoice.renewal_due_on is None
        or invoice.account_id is None
        or invoice.due_on <= auth.utcnow().date()
        or not billing.policy(db).enabled
    ):
        return False
    # Starting a subscription must not leave another checkout that can charge
    # the same period or lock in terms that differ from a later issued invoice.
    related = select(BillingInvoice).where(
        BillingInvoice.account_id == invoice.account_id,
        BillingInvoice.renewal_due_on.is_not(None),
        BillingInvoice.voided_at.is_(None),
        or_(BillingInvoice.due_on >= invoice.due_on, BillingInvoice.paid_at.is_(None)),
    )
    for other in db.scalars(related):
        if other.paid_at is not None:
            return False
        if (
            other.due_on < invoice.due_on
            or checkout_attempts.active(db, other.id) is not None
        ):
            return False
        attempt = _attempt(db, other.id)
        if (attempt is not None and attempt.state == "capturing") or (
            other.billing_period,
            other.total_cents,
            other.currency,
            other.test_mode,
        ) != (
            invoice.billing_period,
            invoice.total_cents,
            invoice.currency,
            invoice.test_mode,
        ):
            return False
    return True


def _require_checkout(
    db: Session, invoice: BillingInvoice, settings: Settings
) -> dict[str, str]:
    billing_payments.require_payable(db, invoice, settings)
    owner = db.get(User, invoice.owner_id)
    if owner is None or owner.status != "active" or owner.reseller_id is not None:
        raise Conflict("Billing for this invoice is unavailable.")
    if checkout_attempts.active(db, invoice.id) is not None:
        raise Conflict("Wait for Stripe checkout to settle or expire.")
    try:
        return paypal.amount(invoice.total_cents, invoice.currency)
    except ValueError as exc:
        raise Conflict(str(exc)) from None


def can_pay(db: Session, invoice: BillingInvoice, settings: Settings) -> bool:
    if not paypal.configured(settings) or billing.paypal_blocks_payment(db, invoice):
        return False
    try:
        _require_checkout(db, invoice, settings)
    except (Conflict, stripe.StripeError):
        return False
    return True


def start(
    db: Session,
    settings: Settings,
    owner_id: int,
    invoice_id: int,
    ip: str,
    *,
    recurring: bool,
    require_license: Callable[[], None],
) -> str:
    with dispatch(settings, invoice_id), paypal.PayPal(settings) as gateway:
        with write_transaction(db):
            invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
            money = _require_checkout(db, invoice, settings)
            if invoice.order_id is not None:
                require_license()
            enrollment = billing.covering_subscription(db, invoice)
            attempt = _attempt(db, invoice_id)
            if enrollment is not None and (
                not recurring or enrollment.invoice_id != invoice_id
            ):
                raise Conflict("This renewal is covered by a PayPal subscription.")
            if attempt is not None and attempt.state == "capturing":
                raise Conflict("PayPal is confirming this payment.")
            if attempt is not None and attempt.state == "awaiting_approval":
                if not recurring:
                    _close(db, attempt, owner_id, ip)
                    db.flush()
                    attempt = None
                elif not _can_enroll(db, invoice, settings):
                    raise Conflict("This invoice is unavailable for automatic renewal.")
            if (
                attempt is not None
                and attempt.subscription_account_id is None
                and (recurring or auth.utcnow() >= attempt.started_at + CREATE_WINDOW)
            ):
                attempt.state = "closed"
                db.flush()
                attempt = None
            if attempt is None:
                if recurring and not can_subscribe(db, invoice, settings):
                    raise Conflict("This invoice is unavailable for automatic renewal.")
                attempt = PayPalCheckout(
                    token=token_hex(16),
                    invoice_id=invoice.id,
                    subscription_account_id=invoice.account_id if recurring else None,
                    test_mode=invoice.test_mode,
                    state="awaiting_approval" if recurring else "open",
                    started_at=auth.utcnow(),
                )
                db.add(attempt)
                audit(
                    db,
                    "billing.paypal_checkout_reserved",
                    f"invoice:{invoice_id}",
                    user_id=owner_id,
                    ip=ip,
                    details={"recurring": recurring},
                )
            elif attempt.approval_url is not None:
                if attempt.state not in ("open", "awaiting_approval"):
                    raise Conflict(
                        "A PayPal subscription already exists for this account."
                    )
                return attempt.approval_url
            else:
                if (
                    recurring and attempt.state == "open"
                ) or auth.utcnow() >= attempt.started_at + CREATE_WINDOW:
                    raise Conflict(
                        "Cancel the previous PayPal enrollment and try again."
                    )
                audit(
                    db,
                    "billing.paypal_checkout_retried",
                    f"invoice:{invoice_id}",
                    user_id=owner_id,
                    ip=ip,
                )
            token, plan_id = attempt.token, attempt.plan_id
            period, due_on = invoice.billing_period, invoice.due_on

        if recurring and plan_id is None:
            plan_id = gateway.subscription_plan(money, period, token)
            with write_transaction(db):
                _reserved(db, token).plan_id = plan_id
        result = (
            gateway.subscription(invoice_id, plan_id, due_on, token)
            if plan_id is not None
            else gateway.order(invoice_id, money, token)
        )
        remote_id = paypal.provider_id(result.get("id"))
        url = paypal.approval_url(result, sandbox=gateway.sandbox)
        with write_transaction(db):
            invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
            attempt = _reserved(db, token)
            attempt.provider_id = remote_id
            attempt.approval_url = url
            ended = (
                not billing.payment_source_available(db, invoice)
                or invoice.paid_at is not None
            )
            if ended and not recurring:
                attempt.state = "closed"
            audit(
                db,
                "billing.paypal_checkout_opened",
                f"invoice:{invoice_id}",
                user_id=owner_id,
                ip=ip,
                details={"recurring": recurring, "provider_id": remote_id},
            )
        if ended:
            raise Conflict("This invoice is no longer payable.")
        return url


def _close(
    db: Session, attempt: PayPalCheckout, actor: int | None, ip: str | None
) -> None:
    if attempt.state != "closed":
        attempt.state = "closed"
        audit(
            db,
            "billing.paypal_checkout_closed",
            f"invoice:{attempt.invoice_id}",
            user_id=actor,
            ip=ip,
            details={"provider_id": attempt.provider_id},
        )


def cancel_subscription(
    db: Session,
    settings: Settings,
    invoice_id: int,
    actor: int,
    owner_id: int | None,
    ip: str,
) -> None:
    with db.begin():
        invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
        enrollment = billing.subscription(db, invoice.account_id)
        if enrollment is None:
            return
        anchor_id = enrollment.invoice_id
    with dispatch(settings, anchor_id):
        with write_transaction(db):
            invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
            enrollment = billing.subscription(db, invoice.account_id)
            if enrollment is None:
                return
            if enrollment.invoice_id != anchor_id:
                raise Conflict("The subscription has changed. Refresh billing.")
            token, remote_id, sandbox = (
                enrollment.token,
                enrollment.provider_id,
                enrollment.test_mode,
            )
            needs_remote = (
                remote_id is not None and enrollment.state != "awaiting_approval"
            )
            if needs_remote and sandbox != settings.stripe_test_mode:
                raise Conflict(
                    "Switch to the subscription's billing mode before cancelling."
                )
            audit(
                db,
                "billing.paypal_subscription_cancel_requested",
                f"invoice:{anchor_id}",
                user_id=actor,
                ip=ip,
                details={"provider_id": remote_id},
            )
            if not needs_remote or remote_id is None:
                _close(db, enrollment, actor, ip)
                return
        with paypal.PayPal(settings) as gateway:
            path = f"/v1/billing/subscriptions/{paypal.provider_id(remote_id)}"
            try:
                gateway.request(
                    "POST",
                    f"{path}/cancel",
                    {"reason": "Cancelled in Lpanel"},
                    key=f"x-{token}",
                )
            except paypal.Refused:
                if gateway.request("GET", path).get("status") not in (
                    "CANCELLED",
                    "EXPIRED",
                ):
                    raise
        with write_transaction(db):
            _close(db, _reserved(db, token), actor, ip)


def _received(
    db: Session,
    invoice: BillingInvoice,
    reference: str,
    money: tuple[int, str],
    ip: str | None,
    *,
    applicable: bool,
) -> None:
    if (
        billing_ledger.find(db, "paypal", "payment", reference, invoice.test_mode)
        is not None
    ):
        return
    apply = (
        applicable
        and billing.status(invoice) == "unpaid"
        and billing.payment_source_available(db, invoice)
        and checkout_attempts.active(db, invoice.id) is None
        and money == (invoice.total_cents, invoice.currency)
    )
    if apply:
        billing.record_payment(db, invoice, auth.utcnow())
    billing_ledger.add(
        db,
        invoice,
        "payment",
        "paypal",
        billing_ledger.BankPayment(
            reference=reference,
            amount_cents=str(money[0]),
            currency=money[1],
        ),
        ip=ip,
        review=not apply,
    )


def _apply_capture(
    db: Session, attempt: PayPalCheckout, capture: dict[str, Any], ip: str | None
) -> None:
    if capture.get("status") == "COMPLETED":
        invoice = db.get_one(BillingInvoice, attempt.invoice_id)
        _received(
            db,
            invoice,
            paypal.provider_id(capture.get("id")),
            paypal.parse_amount(capture.get("amount")),
            ip,
            applicable=attempt.state == "capturing",
        )
        _close(db, attempt, None, ip)
    elif capture.get("status") in ("DECLINED", "FAILED"):
        _close(db, attempt, None, ip)


def _activate_subscription(
    db: Session,
    gateway: paypal.PayPal,
    token: str,
    remote_id: str,
    actor: int | None,
    ip: str,
) -> None:
    path = f"/v1/billing/subscriptions/{remote_id}"
    remote = gateway.request("GET", path)
    if remote.get("id") != remote_id:
        raise paypal.InvalidEvent
    status = remote.get("status")
    with write_transaction(db):
        attempt = _reserved(db, token)
        if attempt.state not in ("awaiting_approval", "activating"):
            return
        if status in ("CANCELLED", "EXPIRED"):
            _close(db, attempt, actor, ip)
            return
        if attempt.state == "awaiting_approval":
            if status != "APPROVED":
                raise Conflict("Approve the PayPal subscription before confirming it.")
            invoice = billing_payments.owned_invoice(db, attempt.invoice_id, actor)
            _require_checkout(db, invoice, gateway.settings)
            if not _can_enroll(db, invoice, gateway.settings):
                raise Conflict("This invoice is unavailable for automatic renewal.")
            attempt.state = "activating"
            audit(
                db,
                "billing.paypal_subscription_activation_requested",
                f"invoice:{invoice.id}",
                user_id=actor,
                ip=ip,
                details={"provider_id": remote_id},
            )
    if status == "APPROVED":
        gateway.request(
            "POST",
            f"{path}/activate",
            {"reason": "Approved in Lpanel"},
            key=f"a-{token}",
        )
    elif status != "ACTIVE":
        raise paypal.Unavailable("PayPal is still confirming subscription activation.")
    with write_transaction(db):
        attempt = _reserved(db, token)
        if attempt.state == "activating":
            attempt.state = "active"
            audit(
                db,
                "billing.paypal_subscription_activated",
                f"invoice:{attempt.invoice_id}",
                user_id=actor,
                ip=ip,
                details={"provider_id": remote_id},
            )


def capture(
    db: Session,
    settings: Settings,
    invoice_id: int,
    owner_id: int | None,
    ip: str,
    *,
    expected_order: str | None = None,
) -> None:
    with dispatch(settings, invoice_id), paypal.PayPal(settings) as gateway:
        with write_transaction(db):
            invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
            attempt = _attempt(db, invoice_id)
            if attempt is None or attempt.provider_id is None:
                return
            order_id = paypal.provider_id(attempt.provider_id)
            if expected_order is not None and order_id != expected_order:
                return
            if attempt.test_mode != gateway.sandbox:
                raise Conflict("This checkout belongs to a different billing mode.")
            recurring = attempt.subscription_account_id is not None
            if recurring:
                if not (
                    expected_order is None
                    and (
                        attempt.state == "activating"
                        or (
                            attempt.state == "awaiting_approval"
                            and owner_id is not None
                        )
                    )
                ):
                    return
            elif attempt.state != "capturing":
                _require_checkout(db, invoice, settings)
                if billing.covering_subscription(db, invoice) is not None:
                    raise Conflict("This renewal is covered by a PayPal subscription.")
            token = attempt.token
        if recurring:
            _activate_subscription(db, gateway, token, order_id, owner_id, ip)
            return
        path = f"/v2/checkout/orders/{order_id}"
        order = gateway.request("GET", path)
        if order.get("id") != order_id:
            raise paypal.InvalidEvent
        if order.get("status") == "APPROVED":
            with write_transaction(db):
                invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
                attempt = _reserved(db, token)
                if attempt.state == "closed":
                    return
                if attempt.state != "capturing":
                    _require_checkout(db, invoice, settings)
                    if billing.covering_subscription(db, invoice) is not None:
                        raise Conflict(
                            "This renewal is covered by a PayPal subscription."
                        )
                    attempt.state = "capturing"
                    audit(
                        db,
                        "billing.paypal_capture_requested",
                        f"invoice:{invoice_id}",
                        user_id=owner_id,
                        ip=ip,
                        details={"provider_id": order_id},
                    )
            try:
                order = gateway.request("POST", f"{path}/capture", {}, key=f"c-{token}")
            except paypal.Refused as exc:
                if "ORDER_ALREADY_CAPTURED" in exc.issues:
                    order = gateway.request("GET", path)
                elif exc.issues & {
                    "INSTRUMENT_DECLINED",
                    "PAYER_CANNOT_PAY",
                    "PAYER_ACTION_REQUIRED",
                    "ORDER_EXPIRED",
                    "TRANSACTION_REFUSED",
                }:
                    with write_transaction(db):
                        _close(db, _reserved(db, token), owner_id, ip)
                    return
                else:
                    raise
        if order.get("id") != order_id:
            raise paypal.InvalidEvent
        if order.get("status") in ("PAYER_ACTION_REQUIRED", "VOIDED", "EXPIRED"):
            with write_transaction(db):
                _close(db, _reserved(db, token), owner_id, ip)
            return
        if order.get("status") != "COMPLETED":
            return
        units = order.get("purchase_units")
        if (
            not isinstance(units, list)
            or len(units) != 1
            or not isinstance(units[0], dict)
            or units[0].get("custom_id") not in (None, token)
        ):
            raise paypal.InvalidEvent
        payments = units[0].get("payments")
        captures = payments.get("captures") if isinstance(payments, dict) else None
        if (
            not isinstance(captures, list)
            or len(captures) != 1
            or not isinstance(captures[0], dict)
        ):
            raise paypal.InvalidEvent
        with write_transaction(db):
            _apply_capture(db, _reserved(db, token), captures[0], ip)


def _subscription_sale(
    db: Session, attempt: PayPalCheckout, resource: dict[str, Any], ip: str
) -> None:
    anchor = db.get_one(BillingInvoice, attempt.invoice_id)
    timestamp = resource.get("create_time")
    if resource.get("state") != "completed" or not isinstance(timestamp, str):
        raise paypal.InvalidEvent
    try:
        when = datetime.fromisoformat(timestamp)
        if when.tzinfo is None:
            raise ValueError
        paid_on = when.astimezone(UTC).date()
    except ValueError:
        raise paypal.InvalidEvent from None
    invoice = db.scalar(
        select(BillingInvoice)
        .where(
            BillingInvoice.account_id == attempt.subscription_account_id,
            BillingInvoice.owner_id == anchor.owner_id,
            BillingInvoice.test_mode == anchor.test_mode,
            BillingInvoice.renewal_due_on >= anchor.due_on,
            # February can shift the provider's subsequent billing day by up
            # to three days. Allocate to the panel's corresponding cycle.
            BillingInvoice.renewal_due_on <= paid_on + timedelta(days=3),
            BillingInvoice.period_end > paid_on,
            BillingInvoice.voided_at.is_(None),
        )
        .order_by(BillingInvoice.renewal_due_on.desc())
        .limit(1)
    )
    if (
        invoice is None
        and attempt.state != "closed"
        and billing.payment_source_available(db, anchor)
        and auth.utcnow().date() <= paid_on + timedelta(days=2)
    ):
        raise paypal.Unavailable("PayPal payment is awaiting its renewal invoice.")
    _received(
        db,
        invoice if invoice is not None else anchor,
        paypal.provider_id(resource.get("id")),
        paypal.parse_amount(resource.get("amount"), sale=True),
        ip,
        applicable=invoice is not None,
    )


def _remote_checkout(
    db: Session, remote_id: object, sandbox: bool
) -> PayPalCheckout | None:
    if remote_id is None:
        return None
    return db.scalar(
        select(PayPalCheckout).where(
            PayPalCheckout.provider_id == paypal.provider_id(remote_id),
            PayPalCheckout.test_mode == sandbox,
        )
    )


def process_event(
    db: Session, settings: Settings, event: paypal.Event, ip: str
) -> None:
    resource = event.resource
    kind = event.event_type
    mode = settings.stripe_test_mode
    if kind == "CHECKOUT.ORDER.APPROVED":
        remote_id = paypal.provider_id(resource.get("id"))
        with db.begin():
            if db.get(PayPalEvent, (event.id, mode)) is not None:
                return
            attempt = _remote_checkout(db, remote_id, settings.stripe_test_mode)
            if attempt is None or attempt.state == "closed":
                return
            invoice_id = attempt.invoice_id
        # A local payment or an administrative close wins before capture is
        # reserved. A busy dispatch should be retried by PayPal.
        try:
            capture(db, settings, invoice_id, None, ip, expected_order=remote_id)
        except Conflict:
            with db.begin():
                invoice = db.get_one(BillingInvoice, invoice_id)
                if billing.status(
                    invoice
                ) == "unpaid" and billing.payment_source_available(db, invoice):
                    raise
        with write_transaction(db):
            _remember(db, event, invoice_id, ip, mode)
        return

    with write_transaction(db):
        if db.get(PayPalEvent, (event.id, mode)) is not None:
            return
        attempt = None
        if kind in (
            "PAYMENT.CAPTURE.COMPLETED",
            "PAYMENT.CAPTURE.DECLINED",
            "PAYMENT.CAPTURE.DENIED",
        ):
            supplementary = resource.get("supplementary_data")
            ids = (
                supplementary.get("related_ids")
                if isinstance(supplementary, dict)
                else None
            )
            attempt = _remote_checkout(
                db,
                ids.get("order_id") if isinstance(ids, dict) else None,
                settings.stripe_test_mode,
            )
            if attempt is None:
                attempt = _remote_checkout(
                    db,
                    _parent_payment(resource, "checkout/orders"),
                    settings.stripe_test_mode,
                )
            if attempt is not None and attempt.subscription_account_id is None:
                if (
                    kind == "PAYMENT.CAPTURE.COMPLETED"
                    and resource.get("status") != "COMPLETED"
                ):
                    raise paypal.InvalidEvent
                if kind == "PAYMENT.CAPTURE.COMPLETED":
                    _apply_capture(db, attempt, resource, ip)
                else:
                    _close(db, attempt, None, ip)
        elif kind == "PAYMENT.SALE.COMPLETED":
            attempt = _remote_checkout(
                db, resource.get("billing_agreement_id"), settings.stripe_test_mode
            )
            if attempt is not None and attempt.subscription_account_id is not None:
                _subscription_sale(db, attempt, resource, ip)
        elif kind in (
            "BILLING.SUBSCRIPTION.ACTIVATED",
            "BILLING.SUBSCRIPTION.CANCELLED",
            "BILLING.SUBSCRIPTION.EXPIRED",
            "BILLING.SUBSCRIPTION.SUSPENDED",
        ):
            attempt = _remote_checkout(
                db, resource.get("id"), settings.stripe_test_mode
            )
            if attempt is not None and attempt.subscription_account_id is not None:
                if kind.endswith(("CANCELLED", "EXPIRED")):
                    _close(db, attempt, None, ip)
                elif attempt.state != "closed":
                    attempt.state = (
                        "active" if kind.endswith("ACTIVATED") else "suspended"
                    )
        elif kind in ("PAYMENT.CAPTURE.REFUNDED", "PAYMENT.SALE.REFUNDED"):
            _refund(db, settings, event, ip)
        if attempt is not None:
            _remember(db, event, attempt.invoice_id, ip, mode)


def _remember(
    db: Session, event: paypal.Event, invoice_id: int, ip: str, mode: bool
) -> None:
    if db.get(PayPalEvent, (event.id, mode)) is None:
        db.add(PayPalEvent(id=event.id, test_mode=mode, received_at=auth.utcnow()))
        audit(
            db,
            "billing.paypal_event_received",
            f"invoice:{invoice_id}",
            ip=ip,
            details={"event_id": event.id, "event_type": event.event_type},
        )


def _parent_payment(resource: dict[str, Any], collection: str) -> str | None:
    links = resource.get("links")
    if isinstance(links, list):
        for link in links:
            if not isinstance(link, dict) or link.get("rel") != "up":
                continue
            url = link.get("href")
            if isinstance(url, str):
                prefix, separator, reference = url.rpartition("/")
                if separator and prefix.endswith(f"/{collection}"):
                    return paypal.provider_id(reference)
    return None


def _refund(db: Session, settings: Settings, event: paypal.Event, ip: str) -> None:
    resource = event.resource
    sale = event.event_type == "PAYMENT.SALE.REFUNDED"
    if resource.get("state" if sale else "status") != (
        "completed" if sale else "COMPLETED"
    ):
        return
    reference = paypal.provider_id(resource.get("id"))
    mode = settings.stripe_test_mode
    if billing_ledger.find(db, "paypal", "refund", reference, mode) is not None:
        return
    parent = resource.get("sale_id" if sale else "capture_id")
    if parent is None and not sale:
        parent = _parent_payment(resource, "payments/captures")
    if parent is None:
        return
    payment = billing_ledger.find(
        db, "paypal", "payment", paypal.provider_id(parent), mode
    )
    if payment is None:
        raise paypal.Unavailable("PayPal refund is awaiting its payment receipt.")
    invoice = db.get_one(BillingInvoice, payment.invoice_id)
    cents, currency = paypal.parse_amount(resource.get("amount"), sale=sale)
    billing_ledger.add(
        db,
        invoice,
        "refund",
        "paypal",
        billing_ledger.BankPayment(
            reference=reference,
            amount_cents=str(cents),
            currency=currency,
        ),
        ip=ip,
        review=payment.needs_review or currency != payment.currency,
        related_reference=payment.reference,
    )
    if payment.needs_review and currency == payment.currency:
        refunded = sum(
            db.scalars(
                select(BillingEntry.amount_cents).where(
                    BillingEntry.method == "paypal",
                    BillingEntry.kind == "refund",
                    BillingEntry.related_reference == payment.reference,
                    BillingEntry.test_mode == mode,
                    BillingEntry.currency == payment.currency,
                )
            )
        )
        if refunded >= payment.amount_cents:
            payment.resolved_at = auth.utcnow()
    _remember(db, event, invoice.id, ip, mode)


def recover(engine: Engine, settings: Settings, after_id: int) -> int:
    if not paypal.configured(settings):
        return 0
    with Session(engine) as db:
        with db.begin():
            invoice_id = db.scalar(
                select(PayPalCheckout.invoice_id)
                .where(
                    PayPalCheckout.state.in_(("capturing", "activating")),
                    PayPalCheckout.test_mode == settings.stripe_test_mode,
                    PayPalCheckout.invoice_id > after_id,
                )
                .order_by(PayPalCheckout.invoice_id)
                .limit(1)
            )
        if invoice_id is None:
            return 0
        try:
            capture(db, settings, invoice_id, None, "paypal-reconciliation")
        except (Conflict, paypal.Unavailable, paypal.InvalidEvent):
            # Keep the durable reservation and revisit it next pass.
            pass
        return invoice_id
