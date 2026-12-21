from datetime import timedelta

import dns.exception
import dns.name
import dns.rdtypes.ANY.TXT
import dns.resolver
from pydantic import BaseModel
from sqlalchemy.orm import Session

from lpanel.db import write_transaction
from lpanel.models import BillingInvoice, Order
from lpanel.services import auth, billing, billing_payments
from lpanel.services.audit import audit


class DomainProof(BaseModel):
    record_name: str
    record_value: str
    verified: bool


def proof(
    db: Session, invoice: BillingInvoice, require_approval: bool
) -> DomainProof | None:
    if (
        invoice.voided_at is not None
        or invoice.order_id is None
        or invoice.domain_token is None
    ):
        return None
    if require_approval and not invoice.auto_approve:
        return None
    order = db.get(Order, invoice.order_id)
    if order is None or order.status != "pending":
        return None
    record_name = f"{billing.DOMAIN_RECORD_PREFIX}{order.primary_domain}"
    if len(record_name) > 253:
        return None
    return DomainProof(
        record_name=record_name,
        record_value=f"lpanel={invoice.domain_token}",
        verified=billing.verified_domain(invoice, auth.utcnow()),
    )


def long_domain_review(db: Session, invoice: BillingInvoice) -> bool:
    if (
        invoice.order_id is None
        or invoice.domain_token is None
        or billing.status(invoice) != "unpaid"
    ):
        return False
    order = db.get(Order, invoice.order_id)
    return (
        order is not None
        and order.status == "pending"
        and len(billing.DOMAIN_RECORD_PREFIX + order.primary_domain) > 253
    )


def _matches(record_name: str, record_value: str) -> bool:
    name = dns.name.from_text(record_name)
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=3, search=False)
    except dns.exception.DNSException:
        return False
    expected = record_value.encode("ascii")
    return answer.canonical_name == name and any(
        isinstance(item, dns.rdtypes.ANY.TXT.TXT) and b"".join(item.strings) == expected
        for item in answer
    )


def verify(db: Session, invoice_id: int, user_id: int, ip: str) -> DomainProof:
    with write_transaction(db):
        invoice = billing_payments.owned_invoice(db, invoice_id, user_id)
        now = auth.utcnow()
        challenge = proof(db, invoice, billing.policy(db).require_approval)
        if challenge is None:
            raise billing_payments.PaymentConflict(
                "This invoice does not require domain verification."
            )
        if (
            invoice.domain_checked_at is not None
            and now - invoice.domain_checked_at < timedelta(seconds=10)
        ):
            raise billing_payments.PaymentConflict(
                "Wait a few seconds before checking the record again."
            )
        invoice.domain_checked_at = now
        audit(
            db,
            "billing.domain_check_requested",
            f"invoice:{invoice_id}",
            user_id=user_id,
            ip=ip,
        )

    if not _matches(challenge.record_name, challenge.record_value):
        raise billing_payments.PaymentConflict(
            "The DNS TXT record could not be verified yet."
        )
    with write_transaction(db):
        invoice = billing_payments.owned_invoice(db, invoice_id, user_id)
        current = proof(db, invoice, billing.policy(db).require_approval)
        if current is None or (current.record_name, current.record_value) != (
            challenge.record_name,
            challenge.record_value,
        ):
            raise billing_payments.PaymentConflict(
                "The domain verification request changed."
            )
        invoice.domain_verified_at = auth.utcnow()
        audit(
            db,
            "billing.domain_verified",
            f"invoice:{invoice_id}",
            user_id=user_id,
            ip=ip,
        )
    return current.model_copy(update={"verified": True})
