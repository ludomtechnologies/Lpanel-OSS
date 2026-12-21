from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool

from lpanel.models import BillingInvoice
from lpanel.routers.admin.pagination import BeforeId, Page, page
from lpanel.routers.dependencies import (
    Authenticated,
    Client,
    Db,
    client_ip,
    get_license,
    get_settings,
    has_host,
)
from lpanel.services import (
    auth,
    billing,
    billing_domains,
    billing_payments,
    checkout_attempts,
    client_budgets,
    invoice_documents,
    stripe,
)

admin_router = APIRouter(prefix="/billing")
client_router = APIRouter(prefix="/billing")
webhook_router = APIRouter(prefix="/api/billing", include_in_schema=False)
InvoiceId = Annotated[int, Path(ge=1, le=2**63 - 1)]
DocumentFormat = Literal["html", "pdf"]


class InvoiceView(BaseModel):
    id: str
    number: str
    customer_email: str
    description: str
    currency: str
    total_cents: str
    due_on: date
    status: billing.InvoiceStatus
    test_mode: bool
    payable: bool
    order_id: str | None
    pdf_available: bool
    paid_needs_refund: bool
    closing: bool


class AdminBilling(BaseModel):
    settings: billing.BillingPolicy
    stripe_ready: bool
    test_mode: bool
    webhook_url: str | None
    totals: list[billing.CurrencyTotals]
    plan_warnings: list[billing.PlanWarning]
    refund_alerts: int


class AdminInvoiceView(InvoiceView):
    subtotal_cents: int
    correctable: bool
    abandonable: bool


class ClientInvoiceView(InvoiceView):
    domain_proof: billing_domains.DomainProof | None
    manual_domain_review: bool


class ClientBilling(BaseModel):
    can_manage_payment_methods: bool
    test_mode: bool
    invoices: Page[ClientInvoiceView]


class HostedPage(BaseModel):
    url: str


def _view(
    invoice: BillingInvoice, *, payable: bool = False, closing: bool = False
) -> InvoiceView:
    status = billing.status(invoice)
    return InvoiceView(
        id=str(invoice.id),
        number=billing.invoice_number(invoice),
        customer_email=invoice.customer_email,
        description=invoice.description,
        currency=invoice.currency,
        total_cents=str(invoice.total_cents),
        due_on=invoice.due_on,
        status=status,
        test_mode=invoice.test_mode,
        payable=payable,
        closing=closing and status == "unpaid",
        pdf_available=invoice_documents.supports_pdf(invoice),
        paid_needs_refund=invoice.paid_needs_refund,
        order_id=str(invoice.order_id) if invoice.order_id is not None else None,
    )


@contextmanager
def _payment_errors() -> Iterator[None]:
    try:
        yield
    except billing_payments.InvoiceNotFound:
        raise HTTPException(404, "Invoice not found.") from None
    except billing_payments.PaymentConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except stripe.InvalidWebhook:
        raise HTTPException(409, "This invoice is no longer payable.") from None
    except stripe.StripeUnavailable as exc:
        raise HTTPException(503, str(exc)) from None
    except stripe.StripeError as exc:
        raise HTTPException(422, str(exc)) from None
    except client_budgets.RateLimited as exc:
        raise HTTPException(
            429,
            "Too many requests to Stripe. Try again later.",
            headers={"Retry-After": str(exc.retry_after)},
        ) from None


def _reserve_stripe(request: Request, user_id: int) -> None:
    budget: client_budgets.ReadBudget = request.app.state.billing_requests
    budget.reserve(user_id)


@admin_router.get("")
def billing_summary(request: Request, db: Db) -> AdminBilling:
    settings = get_settings(request)
    with db.begin():
        return AdminBilling(
            settings=billing.policy(db),
            stripe_ready=stripe.configured(settings),
            test_mode=settings.stripe_test_mode,
            webhook_url=(
                f"https://{settings.panel_domain}/api/billing/stripe/webhook"
                if settings.panel_domain
                else None
            ),
            totals=billing.dashboard(db, auth.utcnow().date()),
            plan_warnings=billing.plan_warnings(db),
            refund_alerts=db.scalar(
                select(func.count())
                .select_from(BillingInvoice)
                .where(BillingInvoice.paid_needs_refund.is_(True))
            )
            or 0,
        )


@admin_router.put("/settings")
def billing_settings(
    data: billing.BillingPolicyInput,
    request: Request,
    db: Db,
    current: Authenticated,
) -> billing.BillingPolicy:
    if data.enabled and not stripe.configured(get_settings(request)):
        raise HTTPException(
            409, "Configure Stripe on the server before enabling billing."
        )
    return billing.save_policy(db, data, current[1].id, client_ip(request))


@admin_router.get("/invoices")
def admin_invoices(
    request: Request, db: Db, before_id: BeforeId | None = None
) -> Page[AdminInvoiceView]:
    settings = get_settings(request)

    def admin_view(invoice: BillingInvoice) -> AdminInvoiceView:
        attempt = checkout_attempts.active(db, invoice.id)
        return AdminInvoiceView(
            **_view(
                invoice, closing=not billing.payment_source_available(db, invoice)
            ).model_dump(),
            abandonable=attempt is not None
            and not stripe.api_key(settings, attempt.test_mode),
            subtotal_cents=invoice.subtotal_cents,
            correctable=billing_payments.correctable(db, invoice),
        )

    return page(db, select(BillingInvoice), BillingInvoice.id, before_id, admin_view)


@admin_router.post("/invoices/{invoice_id}/correct", status_code=204)
def correct_invoice(
    invoice_id: InvoiceId,
    data: billing_payments.InvoiceCorrection,
    request: Request,
    db: Db,
    current: Authenticated,
) -> None:
    with _payment_errors():
        billing_payments.correct_invoice(
            db, invoice_id, data, current[1].id, client_ip(request)
        )


@admin_router.post("/invoices/{invoice_id}/abandon-checkout", status_code=204)
def abandon_checkout(
    invoice_id: InvoiceId, request: Request, db: Db, current: Authenticated
) -> None:
    with _payment_errors():
        billing_payments.abandon_attempt(
            db, get_settings(request), invoice_id, current[1].id, client_ip(request)
        )


@client_router.get("")
def client_billing(
    request: Request,
    db: Db,
    user: Client,
    before_id: BeforeId | None = None,
) -> ClientBilling:
    settings = get_settings(request)
    ready = stripe.configured(settings)
    with db.begin():
        rules = billing.policy(db)
        query = select(BillingInvoice).where(BillingInvoice.owner_id == user.id)

        def client_view(invoice: BillingInvoice) -> ClientInvoiceView:
            return ClientInvoiceView(
                **_view(
                    invoice,
                    payable=ready and billing_payments.payable(db, invoice, settings),
                    closing=not billing.payment_source_available(db, invoice),
                ).model_dump(),
                domain_proof=billing_domains.proof(db, invoice, rules.require_approval),
                manual_domain_review=billing_domains.long_domain_review(db, invoice),
            )

        invoices = page(
            db,
            query,
            BillingInvoice.id,
            before_id,
            client_view,
        )
        can_manage = ready and (
            rules.enabled
            or bool(invoices.items)
            or db.scalar(query.limit(1)) is not None
        )
    return ClientBilling(
        can_manage_payment_methods=can_manage,
        test_mode=settings.stripe_test_mode,
        invoices=invoices,
    )


def _document(
    db: Db, invoice_id: int, format: DocumentFormat, owner_id: int | None
) -> Response:
    with _payment_errors(), db.begin():
        invoice = billing_payments.owned_invoice(db, invoice_id, owner_id)
    if format == "html" or not invoice_documents.supports_pdf(invoice):
        return HTMLResponse(
            invoice_documents.render_html(invoice),
            headers={
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
                **(
                    {
                        "Content-Disposition": f'attachment; filename="{billing.invoice_number(invoice)}.html"'
                    }
                    if format == "pdf"
                    else {}
                ),
            },
        )
    return Response(
        invoice_documents.render_pdf(invoice),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{billing.invoice_number(invoice)}.pdf"'
        },
    )


@admin_router.get("/invoices/{invoice_id}/{format}")
def admin_invoice_document(
    invoice_id: InvoiceId, format: DocumentFormat, db: Db
) -> Response:
    return _document(db, invoice_id, format, None)


@client_router.get("/invoices/{invoice_id}/{format}")
def client_invoice_document(
    invoice_id: InvoiceId,
    format: DocumentFormat,
    db: Db,
    user: Client,
) -> Response:
    return _document(db, invoice_id, format, user.id)


@client_router.post("/invoices/{invoice_id}/checkout")
def checkout(
    invoice_id: InvoiceId,
    request: Request,
    db: Db,
    current: Authenticated,
) -> HostedPage:
    with _payment_errors():
        _reserve_stripe(request, current[1].id)
        return HostedPage(
            url=billing_payments.open_checkout(
                db,
                get_settings(request),
                current[1].id,
                invoice_id,
                client_ip(request),
                get_license(request).require_active,
            )
        )


@client_router.post("/payment-methods")
def payment_methods(request: Request, db: Db, current: Authenticated) -> HostedPage:
    with _payment_errors():
        _reserve_stripe(request, current[1].id)
        return HostedPage(
            url=billing_payments.open_portal(
                db,
                get_settings(request),
                current[1].id,
                client_ip(request),
            )
        )


@client_router.post("/invoices/{invoice_id}/verify-domain")
def verify_domain(
    invoice_id: InvoiceId, request: Request, db: Db, current: Authenticated
) -> billing_domains.DomainProof:
    with _payment_errors():
        return billing_domains.verify(db, invoice_id, current[1].id, client_ip(request))


@webhook_router.post("/stripe/webhook", status_code=204)
async def stripe_webhook(request: Request, db: Db) -> None:
    settings = get_settings(request)
    if not has_host(request, settings.panel_domain) or not any(
        stripe.webhook_secret(settings, mode) for mode in (True, False)
    ):
        raise HTTPException(404, "Stripe billing is unavailable.")
    signatures = request.headers.getlist("stripe-signature")
    if len(signatures) != 1:
        raise HTTPException(400, "Invalid Stripe webhook.")
    now = auth.utcnow()
    try:
        event = stripe.verified_mode_event(
            await request.body(),
            signatures[0],
            settings,
            now,
        )
        await run_in_threadpool(
            billing_payments.receive_event, db, event, now, client_ip(request)
        )
    except (stripe.InvalidWebhook, stripe.StripeError):
        raise HTTPException(400, "Invalid Stripe webhook.") from None
