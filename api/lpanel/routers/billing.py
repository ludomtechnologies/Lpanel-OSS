import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date
from threading import BoundedSemaphore
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import OperationalError
from starlette.concurrency import run_in_threadpool

from lpanel.config import Settings
from lpanel.models import BillingEntry, BillingInvoice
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
    billing_ledger,
    billing_maya,
    billing_payments,
    billing_paypal,
    checkout_attempts,
    client_budgets,
    invoice_documents,
    maya,
    maya_settings,
    paypal,
    stripe,
)

admin_router = APIRouter(prefix="/billing")
client_router = APIRouter(prefix="/billing")
webhook_router = APIRouter(prefix="/api/billing", include_in_schema=False)
InvoiceId = Annotated[int, Path(ge=1, le=2**63 - 1)]
DocumentFormat = Literal["html", "pdf"]
_paypal_verifications = BoundedSemaphore(8)
_maya_verifications = BoundedSemaphore(8)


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
    paypal_capture_pending: bool
    subscription_status: str | None
    entries: list[billing_ledger.EntryView]


class AdminBilling(BaseModel):
    settings: billing.BillingPolicy
    stripe_ready: bool
    maya_ready: bool
    maya: maya_settings.MayaView
    paypal_ready: bool
    paypal_webhook_url: str | None
    bank_transfer_ready: bool
    paypal_review_count: int
    test_mode: bool
    webhook_url: str | None
    totals: list[billing.CurrencyTotals]
    plan_warnings: list[billing.PlanWarning]
    refund_alerts: int


class AdminInvoiceView(InvoiceView):
    subtotal_cents: int
    correctable: bool
    abandonable: bool
    can_mark_paid: bool
    maya_manager_url: str | None


class ClientInvoiceView(InvoiceView):
    domain_proof: billing_domains.DomainProof | None
    manual_domain_review: bool
    can_pay_bank: bool
    can_pay_maya: bool
    maya_checkout_pending: bool
    can_pay_paypal: bool
    can_subscribe_paypal: bool
    can_resume_paypal: bool


class ClientBilling(BaseModel):
    can_manage_payment_methods: bool
    bank_instructions: str
    test_mode: bool
    invoices: Page[ClientInvoiceView]


class HostedPage(BaseModel):
    url: str


def _view(
    db: Db,
    invoice: BillingInvoice,
    *,
    payable: bool = False,
    closing: bool = False,
    admin: bool = False,
) -> InvoiceView:
    status = billing.status(invoice)
    enrollment = billing.subscription_for_invoice(db, invoice)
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
        paypal_capture_pending=billing.paypal_capture_pending(db, invoice.id),
        subscription_status=enrollment.state if enrollment is not None else None,
        entries=billing_ledger.entries(db, invoice.id, admin=admin),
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
    except maya.InvalidKeys as exc:
        raise HTTPException(422, str(exc)) from None
    except maya.InvalidEvent:
        raise HTTPException(503, "Maya returned an unexpected response.") from None
    except maya.Unavailable as exc:
        raise HTTPException(503, str(exc)) from None
    except paypal.InvalidEvent:
        raise HTTPException(
            503, "PayPal returned an unexpected payment response."
        ) from None
    except paypal.Unavailable as exc:
        raise HTTPException(503, str(exc)) from None
    except stripe.InvalidWebhook:
        raise HTTPException(409, "This invoice is no longer payable.") from None
    except stripe.StripeUnavailable as exc:
        raise HTTPException(503, str(exc)) from None
    except (stripe.StripeError, billing.InvoicePaymentUnavailable) as exc:
        raise HTTPException(422, str(exc)) from None
    except client_budgets.RateLimited as exc:
        raise HTTPException(
            429,
            "Too many billing requests. Try again later.",
            headers={"Retry-After": str(exc.retry_after)},
        ) from None


def _reserve_billing(request: Request, user_id: int) -> None:
    budget: client_budgets.ReadBudget = request.app.state.billing_requests
    budget.reserve(user_id)


@admin_router.get("")
def billing_summary(request: Request, db: Db) -> AdminBilling:
    settings = get_settings(request)
    with db.begin():
        return AdminBilling(
            settings=billing.policy(db),
            stripe_ready=stripe.configured(settings),
            maya_ready=maya_settings.configured(db, settings),
            maya=maya_settings.view(db, settings),
            paypal_ready=paypal.configured(settings),
            paypal_webhook_url=(
                f"https://{settings.panel_domain}/api/billing/paypal/webhook"
                if settings.panel_domain
                else None
            ),
            bank_transfer_ready=bool(settings.billing_bank_instructions.strip()),
            paypal_review_count=db.scalar(
                select(func.count())
                .select_from(BillingEntry)
                .where(
                    BillingEntry.method == "paypal",
                    BillingEntry.kind == "payment",
                    BillingEntry.needs_review.is_(True),
                    BillingEntry.resolved_at.is_(None),
                )
            )
            or 0,
            test_mode=settings.stripe_test_mode,
            webhook_url=(
                f"https://{settings.panel_domain}/api/billing/stripe/webhook"
                if settings.panel_domain
                else None
            ),
            totals=billing.dashboard(db, auth.utcnow().date()),
            plan_warnings=billing.plan_warnings(db, settings),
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
    settings = get_settings(request)
    with db.begin():
        ready = (
            stripe.configured(settings)
            or paypal.configured(settings)
            or settings.billing_bank_instructions.strip()
            or maya_settings.configured(db, settings)
        )
    if data.enabled and not ready:
        raise HTTPException(
            409, "Configure a payment method on the server before enabling billing."
        )
    return billing.save_policy(db, data, current[1].id, client_ip(request))


@admin_router.put("/maya/settings")
def save_maya_settings(
    data: maya_settings.MayaInput,
    request: Request,
    db: Db,
    current: Authenticated,
) -> maya_settings.MayaView:
    settings = get_settings(request)
    with _payment_errors(), billing_payments.serialize_checkout(settings, 0):
        return maya_settings.save(db, settings, data, current[1].id, client_ip(request))


@admin_router.post("/maya/register-webhooks", status_code=204)
def register_maya_webhooks(request: Request, db: Db, current: Authenticated) -> None:
    settings = get_settings(request)
    with _payment_errors(), billing_payments.serialize_checkout(settings, 0):
        maya_settings.register(db, settings, current[1].id, client_ip(request))


@admin_router.get("/invoices")
def admin_invoices(
    request: Request, db: Db, before_id: BeforeId | None = None
) -> Page[AdminInvoiceView]:
    settings = get_settings(request)

    def admin_view(invoice: BillingInvoice) -> AdminInvoiceView:
        attempt = checkout_attempts.active(db, invoice.id)
        view = _view(
            db,
            invoice,
            closing=not billing.payment_source_available(db, invoice),
            admin=True,
        )
        return AdminInvoiceView(
            **view.model_dump(),
            maya_manager_url=(
                maya.MANAGER_URLS[invoice.test_mode]
                if any(
                    entry.method == "maya" and entry.kind == "payment"
                    for entry in view.entries
                )
                else None
            ),
            abandonable=attempt is not None
            and attempt.provider == "stripe"
            and not stripe.api_key(settings, attempt.test_mode),
            subtotal_cents=invoice.subtotal_cents,
            correctable=billing_payments.correctable(db, invoice),
            can_mark_paid=billing_ledger.bank_payable(db, invoice),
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
            db,
            get_settings(request),
            invoice_id,
            data,
            current[1].id,
            client_ip(request),
        )


@admin_router.post("/invoices/{invoice_id}/abandon-checkout", status_code=204)
def abandon_checkout(
    invoice_id: InvoiceId, request: Request, db: Db, current: Authenticated
) -> None:
    with _payment_errors():
        billing_payments.abandon_attempt(
            db, get_settings(request), invoice_id, current[1].id, client_ip(request)
        )


@admin_router.post("/invoices/{invoice_id}/recover-paypal-capture", status_code=204)
def recover_paypal_capture(
    invoice_id: InvoiceId, request: Request, db: Db, current: Authenticated
) -> None:
    with _payment_errors():
        billing_paypal.recover_capture(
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
            can_pay = billing_paypal.can_pay(db, invoice, settings)
            enrollment = billing.subscription_for_invoice(db, invoice)
            attempt = checkout_attempts.active(db, invoice.id)
            return ClientInvoiceView(
                **_view(
                    db,
                    invoice,
                    payable=ready and billing_payments.payable(db, invoice, settings),
                    closing=not billing.payment_source_available(db, invoice),
                ).model_dump(),
                domain_proof=billing_domains.proof(db, invoice, rules.require_approval),
                manual_domain_review=billing_domains.long_domain_review(db, invoice),
                can_pay_bank=bool(settings.billing_bank_instructions.strip())
                and billing_ledger.bank_payable(db, invoice),
                can_pay_maya=billing_maya.can_pay(db, invoice, settings),
                maya_checkout_pending=attempt is not None
                and attempt.provider == "maya",
                can_pay_paypal=can_pay,
                can_subscribe_paypal=can_pay
                and billing_paypal.can_subscribe(db, invoice, settings),
                can_resume_paypal=paypal.configured(settings)
                and enrollment is not None
                and enrollment.invoice_id == invoice.id
                and (
                    enrollment.state == "awaiting_approval"
                    or (
                        enrollment.state == "open"
                        and enrollment.approval_url is not None
                    )
                )
                and enrollment.test_mode == settings.stripe_test_mode,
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
        bank_instructions=settings.billing_bank_instructions
        if user.reseller_id is None
        else "",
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
        _reserve_billing(request, current[1].id)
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


@client_router.post("/invoices/{invoice_id}/maya")
def maya_checkout(
    invoice_id: InvoiceId,
    request: Request,
    db: Db,
    current: Authenticated,
) -> HostedPage:
    with _payment_errors():
        _reserve_billing(request, current[1].id)
        return HostedPage(
            url=billing_maya.start(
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
        _reserve_billing(request, current[1].id)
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


@admin_router.post("/invoices/{invoice_id}/bank-payment", status_code=204)
def bank_payment(
    invoice_id: InvoiceId,
    data: billing_ledger.BankPayment,
    request: Request,
    db: Db,
    current: Authenticated,
) -> None:
    with _payment_errors():
        billing_ledger.mark_paid(
            db, invoice_id, data, current[1].id, client_ip(request)
        )


@admin_router.post("/invoices/{invoice_id}/adjustments", status_code=204)
def invoice_adjustment(
    invoice_id: InvoiceId,
    data: billing_ledger.Adjustment,
    request: Request,
    db: Db,
    current: Authenticated,
) -> None:
    with _payment_errors():
        billing_ledger.adjust(db, invoice_id, data, current[1].id, client_ip(request))


@client_router.post("/invoices/{invoice_id}/paypal")
def paypal_checkout(
    invoice_id: InvoiceId,
    request: Request,
    db: Db,
    current: Authenticated,
    recurring: bool = False,
) -> HostedPage:
    with _payment_errors():
        _reserve_billing(request, current[1].id)
        return HostedPage(
            url=billing_paypal.start(
                db,
                get_settings(request),
                current[1].id,
                invoice_id,
                client_ip(request),
                recurring=recurring,
                require_license=get_license(request).require_active,
            )
        )


@client_router.post("/invoices/{invoice_id}/paypal/capture", status_code=204)
def paypal_capture(
    invoice_id: InvoiceId, request: Request, db: Db, current: Authenticated
) -> None:
    with _payment_errors():
        _reserve_billing(request, current[1].id)
        billing_paypal.capture(
            db, get_settings(request), invoice_id, current[1].id, client_ip(request)
        )


@admin_router.post("/invoices/{invoice_id}/paypal/cancel-subscription", status_code=204)
@client_router.post(
    "/invoices/{invoice_id}/paypal/cancel-subscription", status_code=204
)
def paypal_cancel_subscription(
    invoice_id: InvoiceId, request: Request, db: Db, current: Authenticated
) -> None:
    user = current[1]
    with _payment_errors():
        _reserve_billing(request, user.id)
        billing_paypal.cancel_subscription(
            db,
            get_settings(request),
            invoice_id,
            user.id,
            None if user.role == "admin" else user.id,
            client_ip(request),
        )


def _process_paypal_webhook(
    settings: Settings, db: Db, raw: bytes, headers: dict[str, str], ip: str
) -> None:
    with paypal.PayPal(settings) as gateway:
        event = gateway.verify(raw, headers)
    billing_paypal.process_event(db, settings, event, ip)


@webhook_router.post("/paypal/webhook", status_code=204)
async def paypal_webhook(request: Request, db: Db) -> None:
    settings = get_settings(request)
    if not has_host(request, settings.panel_domain) or not paypal.configured(settings):
        raise HTTPException(404, "PayPal billing is unavailable.")
    headers = {}
    for name in paypal.SIGNATURE_HEADERS:
        values = request.headers.getlist(f"paypal-{name}")
        if len(values) != 1 or not values[0] or len(values[0]) > 2048:
            raise HTTPException(400, "Invalid PayPal webhook headers.")
        headers[name] = values[0]
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > paypal.MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "PayPal webhook exceeds the payload limit.")
        raw.extend(chunk)
    if not _paypal_verifications.acquire(blocking=False):
        raise HTTPException(503, "PayPal webhook verification is busy.")
    try:
        await run_in_threadpool(
            _process_paypal_webhook,
            settings,
            db,
            bytes(raw),
            headers,
            client_ip(request),
        )
    except paypal.InvalidEvent:
        raise HTTPException(400, "Invalid PayPal webhook.") from None
    except (paypal.Unavailable, billing_payments.PaymentConflict):
        raise HTTPException(
            503, "PayPal webhook processing is temporarily unavailable."
        ) from None
    finally:
        _paypal_verifications.release()


def _process_maya_webhook(
    engine: Engine,
    settings: Settings,
    test_mode: bool,
    raw: bytes,
    signature: str,
    timestamp: str,
    ip: str,
) -> None:
    if not _maya_verifications.acquire(blocking=False):
        raise maya.Unavailable("Maya webhook verification is busy.")
    try:
        now = auth.utcnow()
        payload = maya.verified_payload(raw, signature, timestamp, now, test_mode)
        billing_maya.receive(engine, settings, test_mode, payload, now, ip)
    finally:
        _maya_verifications.release()


@webhook_router.post("/maya/webhook", status_code=204)
async def maya_webhook(request: Request) -> None:
    settings = get_settings(request)
    if not has_host(request, settings.panel_domain):
        raise HTTPException(404, "Maya webhook endpoint unavailable.")
    engine: Engine = request.app.state.db
    ip = client_ip(request)
    test_mode = next(
        (mode for mode, ips in maya.WEBHOOK_IPS.items() if ip in ips), None
    )
    if test_mode is None:
        await run_in_threadpool(billing_maya.rejected, engine, "source_ip")
        raise HTTPException(403, "Invalid Maya webhook source.")
    signatures = request.headers.getlist("x-maya-webhook-signature")
    timestamps = request.headers.getlist("x-maya-webhook-timestamp")
    types = request.headers.getlist("content-type")
    if (
        len(signatures) != 1
        or len(signatures[0]) > 2048
        or len(timestamps) != 1
        or len(types) != 1
        or types[0].partition(";")[0].strip().lower() != "application/json"
    ):
        await run_in_threadpool(billing_maya.rejected, engine, "headers")
        raise HTTPException(400, "Invalid Maya webhook headers.")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > maya.MAX_WEBHOOK_BYTES:
            await run_in_threadpool(billing_maya.rejected, engine, "body_size")
            raise HTTPException(413, "Maya webhook exceeds the payload limit.")
        raw.extend(chunk)
    try:
        # Leave time for the HTTP response even if Maya's read API stalls.
        async with asyncio.timeout(4):
            await asyncio.to_thread(
                _process_maya_webhook,
                engine,
                settings,
                test_mode,
                bytes(raw),
                signatures[0],
                timestamps[0],
                ip,
            )
    except maya.InvalidEvent as exc:
        await run_in_threadpool(billing_maya.rejected, engine, str(exc))
        raise HTTPException(400, "Invalid Maya webhook.") from None
    except (
        maya.Unavailable,
        checkout_attempts.DispatchBusy,
        OperationalError,
        TimeoutError,
    ):
        raise HTTPException(
            503, "Maya webhook processing is temporarily unavailable."
        ) from None
