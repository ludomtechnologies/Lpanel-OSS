"""Record money received or returned and credit notes against issued invoices."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.db import write_transaction
from lpanel.models import BillingEntry, BillingInvoice, CheckoutAttempt, User
from lpanel.services import auth, billing, billing_payments, checkout_attempts
from lpanel.services.audit import audit

Kind = Literal["payment", "refund", "credit_note"]


class BankPayment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
    reference: str = Field(min_length=1, max_length=128)
    amount_cents: str = Field(pattern=r"^[1-9][0-9]{0,15}$")
    currency: str = Field(pattern=r"^[A-Z]{3}$")


class Adjustment(BankPayment):
    kind: Literal["refund", "credit_note"]
    note: str = Field(min_length=1, max_length=500)
    payment_reference: str | None = Field(default=None, min_length=1, max_length=128)


class EntryView(BaseModel):
    kind: str
    method: str
    reference: str
    currency: str
    amount_cents: str
    created_at: datetime
    needs_review: bool
    applied: bool
    note: str | None


def entries(db: Session, invoice_id: int, *, admin: bool) -> list[EntryView]:
    return [
        EntryView(
            kind=entry.kind,
            method=entry.method,
            reference=entry.reference,
            currency=entry.currency,
            amount_cents=str(entry.amount_cents),
            created_at=entry.created_at.replace(tzinfo=UTC),
            needs_review=entry.needs_review and entry.resolved_at is None,
            applied=not entry.needs_review,
            note=entry.note if admin else None,
        )
        for entry in db.scalars(
            select(BillingEntry)
            .where(BillingEntry.invoice_id == invoice_id)
            .order_by(BillingEntry.id)
        )
    ]


def find(
    db: Session, method: str, kind: Kind, reference: str, test_mode: bool
) -> BillingEntry | None:
    return db.scalar(
        select(BillingEntry).where(
            BillingEntry.method == method,
            BillingEntry.kind == kind,
            BillingEntry.reference == reference,
            BillingEntry.test_mode == test_mode,
        )
    )


def add(
    db: Session,
    invoice: BillingInvoice,
    kind: Kind,
    method: str,
    data: BankPayment,
    *,
    actor: int | None = None,
    ip: str | None = None,
    review: bool = False,
    note: str | None = None,
    related_reference: str | None = None,
) -> BillingEntry:
    entry = BillingEntry(
        invoice_id=invoice.id,
        kind=kind,
        method=method,
        reference=data.reference,
        test_mode=invoice.test_mode,
        amount_cents=int(data.amount_cents),
        currency=data.currency,
        created_at=auth.utcnow(),
        needs_review=review,
        note=note,
        related_reference=related_reference,
    )
    db.add(entry)
    audit(
        db,
        f"billing.{kind}_recorded",
        f"invoice:{invoice.id}",
        user_id=actor,
        ip=ip,
        details={
            "method": method,
            "reference": data.reference,
            "currency": data.currency,
            "amount_cents": data.amount_cents,
            "needs_review": review,
        },
    )

    return entry


def bank_payable(db: Session, invoice: BillingInvoice) -> bool:
    owner = db.get(User, invoice.owner_id)
    return (
        billing.status(invoice) == "unpaid"
        and billing.payment_source_available(db, invoice)
        and owner is not None
        and owner.reseller_id is None
        and not billing.paypal_blocks_payment(db, invoice)
        and checkout_attempts.active(db, invoice.id) is None
    )


def mark_paid(
    db: Session, invoice_id: int, data: BankPayment, actor: int, ip: str
) -> None:
    with write_transaction(db):
        invoice = billing_payments.owned_invoice(db, invoice_id, None)
        existing = find(
            db, "bank_transfer", "payment", data.reference, invoice.test_mode
        )
        if existing is not None:
            if (existing.invoice_id, existing.amount_cents, existing.currency) == (
                invoice_id,
                int(data.amount_cents),
                data.currency,
            ):
                return
            raise billing_payments.PaymentConflict(
                "This bank transfer reference has already been recorded."
            )
        if not bank_payable(db, invoice):
            raise billing_payments.PaymentConflict(
                "This invoice cannot be settled by bank transfer while closed or awaiting another payment."
            )
        if (invoice.total_cents, invoice.currency) != (
            int(data.amount_cents),
            data.currency,
        ):
            raise billing_payments.PaymentConflict(
                "Enter the full invoice total and currency from the bank transfer."
            )
        billing.record_payment(db, invoice, auth.utcnow())
        add(db, invoice, "payment", "bank_transfer", data, actor=actor, ip=ip)


def _maya_refund(
    db: Session, invoice: BillingInvoice, data: Adjustment, actor: int, ip: str
) -> None:
    assert data.payment_reference is not None
    payment = find(db, "maya", "payment", data.payment_reference, invoice.test_mode)
    if (
        payment is None
        or payment.invoice_id != invoice.id
        or payment.currency != data.currency
    ):
        raise billing_payments.PaymentConflict(
            "Select a Maya payment on this invoice in its original currency."
        )
    existing = find(db, "maya", "refund", data.reference, invoice.test_mode)
    if existing is not None:
        if (
            existing.invoice_id,
            existing.related_reference,
            existing.currency,
            existing.amount_cents,
            existing.note,
        ) == (
            invoice.id,
            payment.reference,
            data.currency,
            int(data.amount_cents),
            data.note,
        ):
            return
        raise billing_payments.PaymentConflict(
            "This Maya refund reference has already been recorded."
        )
    refunded = sum(
        db.scalars(
            select(BillingEntry.amount_cents).where(
                BillingEntry.invoice_id == invoice.id,
                BillingEntry.kind == "refund",
                BillingEntry.method == "maya",
                BillingEntry.related_reference == payment.reference,
                BillingEntry.currency == payment.currency,
            )
        )
    ) + int(data.amount_cents)
    if refunded > payment.amount_cents:
        raise billing_payments.PaymentConflict(
            "This refund would exceed the payment total."
        )
    refund = add(
        db,
        invoice,
        "refund",
        "maya",
        data,
        actor=actor,
        ip=ip,
        note=data.note,
        review=payment.needs_review,
        related_reference=payment.reference,
    )
    if payment.needs_review:
        refund.resolved_at = auth.utcnow()
    if refunded == payment.amount_cents:
        if payment.needs_review:
            # Keep the invoice's late-payment flag so it cannot provision service.
            payment.resolved_at = auth.utcnow()
        else:
            invoice.auto_approve = False


def adjust(db: Session, invoice_id: int, data: Adjustment, actor: int, ip: str) -> None:
    with write_transaction(db):
        invoice = billing_payments.owned_invoice(db, invoice_id, None)
        if data.payment_reference is not None:
            if data.kind != "refund":
                raise billing_payments.PaymentConflict(
                    "Only refunds can specify a Maya payment."
                )
            _maya_refund(db, invoice, data, actor, ip)
            return
        existing = find(db, "manual", data.kind, data.reference, invoice.test_mode)
        if existing is not None:
            if (
                existing.invoice_id,
                existing.amount_cents,
                existing.currency,
                existing.note,
            ) == (invoice_id, int(data.amount_cents), data.currency, data.note):
                return
            raise billing_payments.PaymentConflict(
                "This adjustment reference has already been recorded."
            )
        if invoice.paid_at is None or invoice.currency != data.currency:
            raise billing_payments.PaymentConflict(
                "Adjustments require a paid invoice and its currency."
            )
        paid_entries = db.scalars(
            select(BillingEntry).where(
                BillingEntry.invoice_id == invoice.id,
                BillingEntry.currency == invoice.currency,
            )
        ).all()
        limit = invoice.total_cents
        related_reference = None
        if data.kind == "refund":
            # The invoice has one applied payment. Legacy Stripe payments and
            # manual refunds may have no ledger payment reference.
            payment = next(
                (
                    item
                    for item in paid_entries
                    if item.kind == "payment" and not item.needs_review
                ),
                None,
            )
            if payment is not None:
                if payment.method == "maya":
                    raise billing_payments.PaymentConflict(
                        "Select the original Maya payment to record its refund."
                    )
                if payment.method == "paypal":
                    raise billing_payments.PaymentConflict(
                        "Record PayPal refunds in PayPal so the webhook can reconcile them."
                    )
                related_reference = payment.reference
                limit = payment.amount_cents
            elif any(
                item.kind == "payment" and item.method == "maya"
                for item in paid_entries
            ):
                stripe_payment = db.scalar(
                    select(CheckoutAttempt.token)
                    .where(
                        CheckoutAttempt.invoice_id == invoice.id,
                        CheckoutAttempt.provider == "stripe",
                        (CheckoutAttempt.outcome == "paid")
                        | CheckoutAttempt.late_paid_at.is_not(None),
                    )
                    .limit(1)
                )
                if stripe_payment is None:
                    raise billing_payments.PaymentConflict(
                        "Select the original Maya payment to record its refund."
                    )
            prior = sum(
                item.amount_cents
                for item in paid_entries
                if item.kind == "refund"
                and item.method == "manual"
                and item.related_reference in (None, related_reference)
            )
        else:
            prior = sum(
                item.amount_cents for item in paid_entries if item.kind == "credit_note"
            )
        if prior + int(data.amount_cents) > limit:
            raise billing_payments.PaymentConflict(
                "This refund would exceed the payment total."
                if data.kind == "refund"
                else "This adjustment would exceed the invoice total."
            )
        add(
            db,
            invoice,
            data.kind,
            "manual",
            data,
            actor=actor,
            ip=ip,
            note=data.note,
            related_reference=related_reference,
        )
        if data.kind == "refund" and prior + int(data.amount_cents) == limit:
            invoice.auto_approve = False


def net_paid(db: Session, invoice: BillingInvoice) -> int:
    return invoice.total_cents - sum(
        db.scalars(
            select(BillingEntry.amount_cents).where(
                BillingEntry.invoice_id == invoice.id,
                BillingEntry.currency == invoice.currency,
                BillingEntry.kind == "refund",
                BillingEntry.needs_review.is_(False),
            )
        )
    )
