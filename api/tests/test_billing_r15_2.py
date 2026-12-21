import asyncio
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_billing import _client_session, _create_renewal, _enable
from test_orders import ADMIN_HEADERS, ORDERS, PANEL, SYSTEM_INFO, TYPE_PANEL, panel
from test_resellers import LIMITS

from lpanel.agent import AgentTimeoutError
from lpanel.db import db_path
from lpanel.models import (
    Account,
    AuditLog,
    BillingEntry,
    BillingInvoice,
    BillingSchedule,
    CheckoutAttempt,
    Order,
    OutboxEmail,
    PayPalCheckout,
    PendingAccountCreate,
    Plan,
    Reseller,
)
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import (
    auth,
    billing,
    billing_dunning,
    billing_paypal,
    jobs,
    mailer,
    orders,
    paypal,
)

__all__ = ["panel"]

WEBHOOK = "/api/billing/paypal/webhook"
ORDER = "ORDER-TEST"
CAPTURE = "CAPTURE-TEST"
SUBSCRIPTION = "I-SUBSCRIPTION"
APPROVAL = "https://www.sandbox.paypal.com/checkoutnow?token=ORDER-TEST"
SIGNATURE = {
    "paypal-auth-algo": "SHA256withRSA",
    "paypal-cert-url": "https://api.sandbox.paypal.com/v1/notifications/certs/CERT-test",
    "paypal-transmission-id": "TRANSMISSION-TEST",
    "paypal-transmission-sig": "fixture-signature",
    "paypal-transmission-time": "2027-01-05T00:00:00Z",
}
MONEY = {"currency_code": "USD", "value": "11.00"}


def _configure(app) -> None:
    app.state.settings.paypal_client_id = "client"
    app.state.settings.paypal_client_secret = SecretStr("sandbox-secret")
    app.state.settings.paypal_webhook_id = "sandbox-hook"
    app.state.settings.paypal_product_id = "PROD-TEST"


def _event(kind: str, resource: dict, id_: str) -> bytes:
    return json.dumps(
        {
            "id": id_,
            "event_type": kind,
            "resource": resource,
            "create_time": datetime.now(UTC).isoformat(),
        },
        indent=2,
    ).encode()


def _view(client: TestClient) -> dict:
    response = client.get("/api/client/billing")
    assert response.status_code == 200, response.text
    return response.json()["invoices"]["items"][0]


def _upcoming_renewal(panel: TYPE_PANEL) -> tuple[TestClient, int, int]:
    client, account_id, invoice_id = _create_renewal(panel)
    app, _, _ = panel
    _configure(app)
    due = auth.utcnow().date() + timedelta(days=8)
    with Session(app.state.db) as db, db.begin():
        invoice = db.get_one(BillingInvoice, invoice_id)
        invoice.due_on = invoice.renewal_due_on = invoice.period_start = due
        schedule = db.get_one(BillingSchedule, account_id)
        invoice.period_end = schedule.next_due_on = billing.period_end(
            due, invoice.billing_period, schedule.anchor_day
        )
    return client, account_id, invoice_id


@pytest.mark.parametrize("lost_capture_reply", [False, True])
def test_paypal_order_verified_webhooks_capture_and_refund(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, lost_capture_reply: bool
) -> None:
    client, _, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    _configure(app)
    root = f"/api/client/billing/invoices/{invoice_id}"
    approved = _event("CHECKOUT.ORDER.APPROVED", {"id": ORDER}, "WH-APPROVED")
    receipt = _event(
        "PAYMENT.CAPTURE.COMPLETED",
        {
            "id": CAPTURE,
            "status": "COMPLETED",
            "amount": MONEY,
            "supplementary_data": {"related_ids": {"order_id": ORDER}},
        },
        "WH-COMPLETED",
    )
    refund = _event(
        "PAYMENT.CAPTURE.REFUNDED",
        {
            "id": "REFUND-TEST",
            "status": "COMPLETED",
            "amount": {"currency_code": "USD", "value": "2.00"},
            "links": [
                {
                    "rel": "up",
                    "href": f"https://api.paypal.com/v2/payments/captures/{CAPTURE}",
                }
            ],
        },
        "WH-REFUND",
    )
    raw_notifications = [approved, receipt, refund]
    verification = "FAILURE"
    token = ""
    capture_calls = 0

    def remote(self, method, path, payload=None, *, key=None):
        nonlocal token, capture_calls
        assert self.host == "api-m.sandbox.paypal.com"
        if path.endswith("verify-webhook-signature"):
            envelope = json.loads(payload)
            assert envelope["webhook_id"] == "sandbox-hook"
            assert envelope["transmission_sig"] == SIGNATURE["paypal-transmission-sig"]
            assert any(raw in payload for raw in raw_notifications)
            return {"verification_status": verification}
        if path == "/v2/checkout/orders":
            assert method == "POST"
            (unit,) = payload["purchase_units"]
            assert unit["amount"] == MONEY
            token = unit["custom_id"]
            assert key == f"o-{token}"
            assert payload["payment_source"]["paypal"]["experience_context"][
                "return_url"
            ].startswith(PANEL)
            return {"id": ORDER, "links": [{"rel": "payer-action", "href": APPROVAL}]}
        result = {
            "id": ORDER,
            "status": "COMPLETED",
            "purchase_units": [
                {
                    "custom_id": token,
                    "payments": {
                        "captures": [
                            {"id": CAPTURE, "status": "COMPLETED", "amount": MONEY}
                        ]
                    },
                }
            ],
        }
        if path == f"/v2/checkout/orders/{ORDER}":
            return result if capture_calls else {"id": ORDER, "status": "APPROVED"}
        assert path == f"/v2/checkout/orders/{ORDER}/capture"
        assert method == "POST" and key == f"c-{token}"
        capture_calls += 1
        if lost_capture_reply:
            raise paypal.Unavailable("lost a successful PayPal capture response")
        return result

    monkeypatch.setattr(paypal.PayPal, "request", remote)
    assert client.post(f"{root}/paypal").json() == {"url": APPROVAL}
    assert client.post(WEBHOOK, content=approved).status_code == 400
    assert admin.post(WEBHOOK, content=approved, headers=SIGNATURE).status_code == 404
    cert = SIGNATURE | {"paypal-cert-url": "https://unrelated.example.test/cert"}
    assert client.post(WEBHOOK, content=approved, headers=cert).status_code == 400
    assert client.post(WEBHOOK, content=approved, headers=SIGNATURE).status_code == 400
    assert capture_calls == 0
    assert _view(client)["status"] == "unpaid"
    verification = "SUCCESS"
    if lost_capture_reply:
        assert (
            client.post(WEBHOOK, content=approved, headers=SIGNATURE).status_code == 503
        )
        assert _view(client)["paypal_capture_pending"]
        assert _view(client)["status"] == "unpaid"
    assert client.post(WEBHOOK, content=approved, headers=SIGNATURE).status_code == 204
    assert client.post(WEBHOOK, content=approved, headers=SIGNATURE).status_code == 204
    assert capture_calls == 1
    oversized = b" " * (paypal.MAX_WEBHOOK_BYTES + 1)
    assert client.post(WEBHOOK, content=oversized, headers=SIGNATURE).status_code == 413
    assert client.post(WEBHOOK, content=receipt, headers=SIGNATURE).status_code == 204
    assert client.post(WEBHOOK, content=refund, headers=SIGNATURE).status_code == 204
    assert client.post(WEBHOOK, content=refund, headers=SIGNATURE).status_code == 204
    invoice = _view(client)
    assert invoice["status"] == "paid"
    assert [(entry["kind"], entry["amount_cents"]) for entry in invoice["entries"]] == [
        ("payment", "1100"),
        ("refund", "200"),
    ]
    assert admin.get("/api/admin/billing").json()["totals"][0]["revenue_cents"] == "900"


@pytest.mark.parametrize(
    "response",
    [
        "payer_action",
        "refused",
        "lost_reply",
        "transaction_refused",
        "recovered_refusal",
    ],
)
def test_definitive_failure_releases_paypal_capture_reservation(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, response: str
) -> None:
    client, _, invoice_id = _create_renewal(panel)
    app, _, _ = panel
    _configure(app)
    settings = app.state.settings
    settings.billing_bank_instructions = "Use the invoice number."
    root = f"/api/client/billing/invoices/{invoice_id}/paypal"
    created = []
    payer_action = {"id": ORDER, "status": "PAYER_ACTION_REQUIRED"}
    captures = []

    def remote(_self, method, path, payload=None, *, key=None):
        if path == "/v2/checkout/orders":
            assert method == "POST"
            created.append(key)
            return {
                "id": ORDER if len(created) == 1 else "ORDER-NEW",
                "links": [{"rel": "payer-action", "href": APPROVAL}],
            }
        if path == f"/v2/checkout/orders/{ORDER}":
            assert method == "GET"
            if response == "lost_reply" and captures:
                return payer_action
            return {"id": ORDER, "status": "APPROVED"}
        assert method == "POST" and path == f"/v2/checkout/orders/{ORDER}/capture"
        captures.append(key)
        if response in ("lost_reply", "recovered_refusal") and len(captures) == 1:
            raise paypal.Unavailable("lost capture reply")
        if response == "refused":
            raise paypal.Refused({"PAYER_ACTION_REQUIRED"})
        if response in ("transaction_refused", "recovered_refusal"):
            raise paypal.Refused({"UNPROCESSABLE_ENTITY", "TRANSACTION_REFUSED"})
        return payer_action

    monkeypatch.setattr(paypal.PayPal, "request", remote)
    assert client.post(root).status_code == 200
    captured = client.post(f"{root}/capture")
    if response in ("lost_reply", "recovered_refusal"):
        assert captured.status_code == 503
        assert _view(client)["paypal_capture_pending"]
        assert not _view(client)["can_pay_bank"]
        assert billing_paypal.recover(app.state.db, settings, 0) == invoice_id
    else:
        assert captured.status_code == 204
    invoice = _view(client)
    assert not invoice["paypal_capture_pending"] and invoice["status"] == "unpaid"
    assert invoice["payable"] and invoice["can_pay_bank"] and invoice["can_pay_paypal"]
    assert billing_paypal.recover(app.state.db, settings, 0) == 0
    if response == "recovered_refusal":
        assert len(captures) == 2 and captures[0] == captures[1]
    assert client.post(root).status_code == 200
    assert len(created) == len(set(created)) == 2


@pytest.mark.parametrize("callback_first", [False, True])
def test_paypal_subscription_sale_settles_renewal_without_double_payment(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, callback_first: bool
) -> None:
    client, account_id, invoice_id = _upcoming_renewal(panel)
    app, _, admin = panel
    with Session(app.state.db) as db:
        invoice = db.get_one(BillingInvoice, invoice_id)
        due, owner_id = invoice.due_on, invoice.owner_id
    root = f"/api/client/billing/invoices/{invoice_id}/paypal"
    assert _view(client)["can_subscribe_paypal"]
    verification = {"verification_status": "SUCCESS"}
    path_subscription = f"/v1/billing/subscriptions/{SUBSCRIPTION}"
    activated = False

    def remote(_self, method, path, payload=None, *, key=None):
        nonlocal activated
        if path.endswith("verify-webhook-signature"):
            return verification
        if path == path_subscription:
            assert method == "GET"
            return {"id": SUBSCRIPTION, "status": "ACTIVE" if activated else "APPROVED"}
        assert method == "POST"
        if path == "/v1/billing/plans":
            assert (
                payload["billing_cycles"][0]["pricing_scheme"]["fixed_price"] == MONEY
            )
            assert payload["billing_cycles"][0]["total_cycles"] == 0
            return {"id": "P-PLAN"}
        if path == "/v1/billing/subscriptions":
            assert payload["plan_id"] == "P-PLAN"
            assert payload["start_time"].startswith(due.isoformat())
            assert payload["application_context"]["user_action"] == "CONTINUE"
            assert key == f"s-{payload['custom_id']}"
            return {"id": SUBSCRIPTION, "links": [{"rel": "approve", "href": APPROVAL}]}
        if path == f"{path_subscription}/activate":
            assert not activated
            activated = True
            if callback_first:
                raise paypal.Unavailable("lost a successful PayPal activation response")
            return {}
        assert path == f"{path_subscription}/cancel"
        with Session(app.state.db) as db:
            intent = db.scalars(
                select(AuditLog).where(
                    AuditLog.action == "billing.paypal_subscription_cancel_requested"
                )
            ).one()
            assert (
                intent.user_id == owner_id and intent.target == f"invoice:{invoice_id}"
            )
            assert intent.details == {"provider_id": SUBSCRIPTION}
        if callback_first:
            cancelled = _event(
                "BILLING.SUBSCRIPTION.CANCELLED", {"id": SUBSCRIPTION}, "WH-CANCELLED"
            )
            assert (
                client.post(WEBHOOK, content=cancelled, headers=SIGNATURE).status_code
                == 204
            )
        return {}

    monkeypatch.setattr(paypal.PayPal, "request", remote)
    assert client.post(root, params={"recurring": True}).json() == {"url": APPROVAL}
    pending = _view(client)
    assert pending["subscription_status"] == "awaiting_approval"
    assert pending["can_resume_paypal"] and pending["can_pay_paypal"]
    result = client.post(f"{root}/capture")
    if callback_first:
        assert result.status_code == 503
        assert _view(client)["subscription_status"] == "activating"
        assert billing_paypal.recover(app.state.db, app.state.settings, 0) == invoice_id
    else:
        assert result.status_code == 204
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/checkout").status_code
        == 409
    )
    bank = {"reference": "bank-duplicate", "amount_cents": "1100", "currency": "USD"}
    assert (
        admin.post(
            f"/api/admin/billing/invoices/{invoice_id}/bank-payment", json=bank
        ).status_code
        == 409
    )
    assert admin.delete(f"/api/admin/accounts/{account_id}").status_code == 409
    active = _event("BILLING.SUBSCRIPTION.ACTIVATED", {"id": SUBSCRIPTION}, "WH-ACTIVE")
    assert client.post(WEBHOOK, content=active, headers=SIGNATURE).status_code == 204
    assert _view(client)["subscription_status"] == "active"

    paid = _event(
        "PAYMENT.SALE.COMPLETED",
        {
            "id": "SALE-TEST",
            "state": "completed",
            "billing_agreement_id": SUBSCRIPTION,
            "create_time": datetime(
                due.year, due.month, due.day, 12, tzinfo=UTC
            ).isoformat(),
            "amount": {"currency": "USD", "total": "11.00"},
        },
        "WH-SALE",
    )
    assert client.post(WEBHOOK, content=paid, headers=SIGNATURE).status_code == 204
    assert client.post(WEBHOOK, content=paid, headers=SIGNATURE).status_code == 204
    assert _view(client)["status"] == "paid"
    assert client.post(f"{root}/cancel-subscription").status_code == 204
    assert client.post(WEBHOOK, content=active, headers=SIGNATURE).status_code == 204
    with Session(app.state.db) as db:
        assert db.scalars(select(PayPalCheckout)).one().state == "closed"
        assert db.scalars(select(BillingEntry)).one().reference == "SALE-TEST"
        close = db.scalars(
            select(AuditLog).where(AuditLog.action == "billing.paypal_checkout_closed")
        ).one()
        assert close.user_id == (None if callback_first else owner_id)


def test_unapproved_enrollment_neither_sets_future_terms_nor_blocks_payment(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, account_id, invoice_id = _upcoming_renewal(panel)
    app, _, admin = panel
    engine, settings = app.state.db, app.state.settings
    settings.billing_bank_instructions = "Use the invoice number."
    with Session(engine) as db:
        next_due = db.get_one(BillingSchedule, account_id).next_due_on
    root = f"/api/client/billing/invoices/{invoice_id}/paypal"

    def remote(_self, method, path, payload=None, *, key=None):
        if path == "/v1/billing/plans":
            return {"id": "P-PLAN"}
        if path == "/v1/billing/subscriptions":
            assert payload["application_context"]["user_action"] == "CONTINUE"
            return {"id": SUBSCRIPTION, "links": [{"rel": "approve", "href": APPROVAL}]}
        assert method == "GET" and path == f"/v1/billing/subscriptions/{SUBSCRIPTION}"
        return {"id": SUBSCRIPTION, "status": "APPROVED"}

    monkeypatch.setattr(paypal.PayPal, "request", remote)
    assert client.post(root, params={"recurring": True}).status_code == 200
    pending = _view(client)
    assert pending["payable"] and pending["can_pay_bank"] and pending["can_pay_paypal"]
    rules = {"enabled": False, "tax_basis_points": 0, "require_approval": True}
    assert admin.put("/api/admin/billing/settings", json=rules).status_code == 200
    assert client.post(f"{root}/capture").status_code == 409
    next_cycle = datetime.combine(next_due, datetime.min.time(), UTC)
    with Session(engine) as db:
        billing.generate_renewals(db, settings, next_cycle)
        assert db.scalars(select(BillingInvoice.id)).all() == [invoice_id]

    assert (
        admin.put(
            "/api/admin/billing/settings", json=rules | {"enabled": True}
        ).status_code
        == 200
    )
    with Session(engine) as db, db.begin():
        db.scalars(select(Plan)).one().price_cents = 2100
    with Session(engine) as db:
        billing.generate_renewals(db, settings, next_cycle - timedelta(days=1))
        next_invoice = db.scalars(
            select(BillingInvoice).where(BillingInvoice.id != invoice_id)
        ).one()
        assert next_invoice.total_cents == 2100
        assert not billing.paypal_blocks_payment(db, next_invoice)
    transfer = {
        "reference": "bank-during-enrollment",
        "amount_cents": "1100",
        "currency": "USD",
    }
    response = admin.post(
        f"/api/admin/billing/invoices/{invoice_id}/bank-payment", json=transfer
    )
    assert response.status_code == 204, response.text
    assert client.post(f"{root}/capture").status_code == 409
    assert client.post(f"{root}/cancel-subscription").status_code == 204
    with Session(engine) as db:
        assert db.scalars(select(PayPalCheckout)).one().state == "closed"


@pytest.mark.parametrize("refund_during_discovery", [False, True])
def test_refunded_approved_order_cannot_create_an_account(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, refund_during_discovery: bool
) -> None:
    app, _, admin = panel
    settings, engine = app.state.settings, app.state.db
    _enable(panel, require_approval=True)
    with Session(engine) as db, db.begin():
        owner = _client_session(db, email="refunded@example.test")
        owner.email_verified_at = auth.utcnow()
        plan = db.scalars(select(Plan)).one()
        order = Order(
            user_id=owner.id,
            plan_id=plan.id,
            plan_snapshot={
                "price_cents": 1000,
                "name": plan.name,
                "currency": "USD",
                "period": "monthly",
            },
            primary_domain="refunded.example.net",
            confirmed_at=auth.utcnow(),
        )
        db.add(order)
        db.flush()
        billing.issue_order_invoice(db, settings, order, owner)
        order_id, revision = order.id, order.revision
        invoice_id = db.scalars(select(BillingInvoice.id)).one()
    path = f"/api/admin/billing/invoices/{invoice_id}"
    payment = {"reference": "BANK-REFUNDED", "amount_cents": "1100", "currency": "USD"}
    assert admin.post(f"{path}/bank-payment", json=payment).status_code == 204
    approval = admin.post(f"{ORDERS}/{order_id}/approve", json={"revision": revision})
    assert approval.status_code == 202, approval.text

    def refund() -> None:
        reply = admin.post(
            f"{path}/adjustments",
            json=payment
            | {
                "kind": "refund",
                "reference": "REFUND-ORDER",
                "amount_cents": "100",
                "note": "Partial refund",
            },
        )
        assert reply.status_code == 204, reply.text

    async def discovery(op, _params, *, response_timeout=None):
        assert op == "system.info"
        refund()
        return {**SYSTEM_INFO, "php_default": "8.9"}

    agent_call = AsyncMock(side_effect=discovery)
    monkeypatch.setattr(app.state.agent, "call", agent_call)
    if not refund_during_discovery:
        refund()
    job = jobs.claim_next_job(engine, include_kind=orders.PROVISION)
    assert job is not None
    outcome = asyncio.run(
        orders.provision(
            app.state.agent,
            engine,
            db_path(settings.db_url),
            settings,
            app.state.license,
            job,
        )
    )
    assert (
        outcome.error == "The order's payment was refunded and requires billing review."
    )
    jobs.finish_job(engine, job.id, outcome)
    assert [call.args[0] for call in agent_call.await_args_list] == (
        ["system.info"] if refund_during_discovery else []
    )
    with Session(engine) as db:
        assert db.get_one(Order, order_id).status == "failed"
        assert db.scalars(select(Account)).all() == []
        assert db.scalars(select(PendingAccountCreate)).all() == []


@pytest.mark.parametrize("try_manual_unsuspend", [False, True])
def test_live_dunning_reconciles_access_after_payment_and_preserves_manual_holds(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, try_manual_unsuspend: bool
) -> None:
    client, account_id, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    settings = app.state.settings
    settings.stripe_test_mode = False
    settings.stripe_secret_key = SecretStr("")
    settings.billing_bank_instructions = "Use the invoice number."
    settings_path = "/api/admin/billing/settings"
    result = admin.put(
        settings_path,
        json={
            "enabled": True,
            "tax_basis_points": 0,
            "require_approval": False,
            "reminders_enabled": True,
            "suspend_overdue": True,
            "grace_days": 5,
        },
    )
    assert result.status_code == 200, result.text
    today = auth.utcnow().date()
    due = today + timedelta(days=7)
    with Session(app.state.db) as db, db.begin():
        invoice = db.get_one(BillingInvoice, invoice_id)
        invoice.test_mode = False
        invoice.renewal_due_on = invoice.due_on = due
        invoice.period_end = due + timedelta(days=30)
    for day in (
        today,
        today,
        due,
        due,
        due + timedelta(days=3),
        due + timedelta(days=3),
    ):
        with Session(app.state.db) as db:
            billing_dunning.queue_reminders(db, settings, day)
    with Session(app.state.db) as db:
        reminders = db.scalars(
            select(OutboxEmail)
            .where(OutboxEmail.template == "billing_reminder")
            .order_by(OutboxEmail.id)
        ).all()
        assert [notice.context["phase"] for notice in reminders] == [
            "before",
            "due",
            "overdue",
        ]
        assert (
            b"https://panel.example.test/billing"
            in mailer._render(
                settings,
                reminders[0],
                mailer.mailbox_address(settings.smtp_from, "sender"),
            ).as_bytes()
        )

    agent = app.state.agent
    agent_call = AsyncMock(
        side_effect=[
            AgentTimeoutError("lost reply"),
            {"suspended": True},
            *([AgentTimeoutError("lost manual reply")] if try_manual_unsuspend else []),
            {},
        ]
    )
    monkeypatch.setattr(agent, "call", agent_call)

    def reconcile(on):
        with Session(app.state.db) as db:
            billing_dunning.reconcile(
                db, agent, settings, db_path(settings.db_url), on, 0
            )

    reconcile(due + timedelta(days=4))
    agent_call.assert_not_awaited()
    reconcile(due + timedelta(days=5))
    with Session(app.state.db) as db:
        assert db.get_one(Account, account_id).billing_suspension == "suspending"
    reconcile(due + timedelta(days=5))
    with Session(app.state.db) as db:
        assert db.get_one(Account, account_id).status == "suspended"
    if try_manual_unsuspend:
        assert admin.post(f"/api/admin/accounts/{account_id}/unsuspend").is_server_error
        with Session(app.state.db) as db:
            account = db.get_one(Account, account_id)
            assert (account.status, account.billing_suspension) == (
                "suspended",
                "suspended",
            )
    endpoint = f"/api/admin/billing/invoices/{invoice_id}/bank-payment"
    transfer = {"reference": "bank-123", "amount_cents": "1100", "currency": "USD"}
    assert client.post(endpoint, json=transfer).status_code in (403, 404)
    posted = admin.post(endpoint, json=transfer)
    assert posted.status_code == 204, posted.text
    assert admin.post(endpoint, json=transfer).status_code == 204
    assert (
        client.get("/api/client/billing").json()["bank_instructions"]
        == settings.billing_bank_instructions
    )
    reconcile(due + timedelta(days=5))
    assert [call.args[0] for call in agent_call.await_args_list] == [
        "account.suspend",
        "account.status",
        *(["account.unsuspend"] if try_manual_unsuspend else []),
        "account.unsuspend",
    ]
    with Session(app.state.db) as db, db.begin():
        account = db.get_one(Account, account_id)
        assert account.status == "active"
        assert account.billing_suspension is None
        assert not billing_dunning.notice_pending(
            db, invoice_id, "renewal@example.test"
        )
        account.status = "suspended"
    reconcile(due + timedelta(days=5))
    assert agent_call.await_count == (4 if try_manual_unsuspend else 3)
    with Session(app.state.db) as db:
        assert db.get_one(Account, account_id).status == "suspended"
        assert (
            db.scalars(select(BillingEntry).where(BillingEntry.kind == "payment"))
            .one()
            .reference
            == "bank-123"
        )
    adjustment = f"/api/admin/billing/invoices/{invoice_id}/adjustments"
    note = {
        "kind": "credit_note",
        "reference": "CN-1",
        "amount_cents": "340",
        "currency": "USD",
        "note": "Service credit",
    }
    assert admin.post(adjustment, json=note).status_code == 204
    assert admin.post(adjustment, json=note).status_code == 204
    assert (
        admin.post(
            adjustment, json=note | {"amount_cents": "1200", "reference": "CN-2"}
        ).status_code
        == 409
    )
    assert _view(client)["entries"][-1]["note"] is None


def _enable_live_dunning(panel: TYPE_PANEL) -> None:
    app, _, admin = panel
    app.state.settings.stripe_test_mode = False
    result = admin.put(
        "/api/admin/billing/settings",
        json={
            "enabled": True,
            "tax_basis_points": 0,
            "require_approval": True,
            "suspend_overdue": True,
            "grace_days": 5,
        },
    )
    assert result.status_code == 200, result.text


def test_dunning_requires_a_payment_method_that_accepts_the_invoice(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, account_id, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    settings = app.state.settings
    _configure(app)
    _enable_live_dunning(panel)
    today = auth.utcnow().date()
    next_due = today + timedelta(days=6)
    with Session(app.state.db) as db, db.begin():
        invoice = db.get_one(BillingInvoice, invoice_id)
        invoice.test_mode = False
        invoice.currency = "INR"
        schedule = db.get_one(BillingSchedule, account_id)
        schedule.next_due_on = next_due
        db.get_one(Plan, db.get_one(Account, account_id).plan_id).currency = "INR"

    notice = admin.get("/api/admin/billing").json()["plan_warnings"]
    assert len(notice) == 1 and "INR" in notice[0]["message"]
    invoice_view = _view(client)
    assert not any(
        invoice_view[key] for key in ("payable", "can_pay_bank", "can_pay_paypal")
    )
    correction = admin.post(
        f"/api/admin/billing/invoices/{invoice_id}/correct",
        json={
            "currency": "INR",
            "subtotal_cents": 2000,
            "previous_currency": "INR",
            "previous_subtotal_cents": 1000,
        },
    )
    assert correction.status_code == 422, correction.text
    with Session(app.state.db) as db:
        billing.generate_renewals(db, settings, auth.utcnow())
        assert db.scalars(select(BillingInvoice.id)).all() == [invoice_id]
        assert db.get_one(BillingSchedule, account_id).next_due_on == next_due

    agent_call = AsyncMock(return_value={})
    monkeypatch.setattr(app.state.agent, "call", agent_call)

    def reconcile() -> None:
        with Session(app.state.db) as db:
            billing_dunning.reconcile(
                db, app.state.agent, settings, db_path(settings.db_url), next_due, 0
            )

    reconcile()
    agent_call.assert_not_awaited()

    settings.billing_bank_instructions = "Use the invoice number."
    assert _view(client)["can_pay_bank"]
    reconcile()
    with Session(app.state.db) as db:
        account = db.get_one(Account, account_id)
        assert (account.status, account.billing_suspension) == (
            "suspended",
            "suspended",
        )

    settings.billing_bank_instructions = ""
    reconcile()
    with Session(app.state.db) as db:
        account = db.get_one(Account, account_id)
        assert (account.status, account.billing_suspension) == ("active", None)
    assert [call.args[0] for call in agent_call.await_args_list] == [
        "account.suspend",
        "account.unsuspend",
    ]
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(Plan)).one().currency = "USD"
    with Session(app.state.db) as db:
        billing.generate_renewals(db, settings, auth.utcnow())
    assert _view(client)["can_pay_paypal"]


@pytest.mark.parametrize("manual_succeeded", [False, True])
def test_manual_suspend_keeps_billing_recovery_until_agent_confirms(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, manual_succeeded: bool
) -> None:
    _, account_id, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    settings = app.state.settings
    settings.billing_bank_instructions = "Use the invoice number."
    _enable_live_dunning(panel)
    with Session(app.state.db) as db, db.begin():
        db.get_one(BillingInvoice, invoice_id).test_mode = False

    agent = app.state.agent
    agent_call = AsyncMock(
        side_effect=[
            AgentTimeoutError("lost billing suspension reply"),
            {} if manual_succeeded else AgentTimeoutError("manual request failed"),
            {"suspended": True},
            {},
        ]
    )
    monkeypatch.setattr(agent, "call", agent_call)
    overdue = auth.utcnow().date() + timedelta(days=6)

    def reconcile() -> None:
        with Session(app.state.db) as db:
            billing_dunning.reconcile(
                db, agent, settings, db_path(settings.db_url), overdue, 0
            )

    reconcile()
    with Session(app.state.db) as db:
        account = db.get_one(Account, account_id)
        assert (account.status, account.billing_suspension) == ("active", "suspending")
    manual = admin.post(f"/api/admin/accounts/{account_id}/suspend")
    if manual_succeeded:
        assert manual.is_success, manual.text
    else:
        assert manual.is_server_error, manual.text
    with Session(app.state.db) as db:
        account = db.get_one(Account, account_id)
        assert account.billing_suspension == (
            None if manual_succeeded else "suspending"
        )

    result = admin.post(
        f"/api/admin/billing/invoices/{invoice_id}/bank-payment",
        json={"reference": "paid-renewal", "amount_cents": "1100", "currency": "USD"},
    )
    assert result.status_code == 204, result.text
    reconcile()
    with Session(app.state.db) as db:
        account = db.get_one(Account, account_id)
        assert account.status == ("suspended" if manual_succeeded else "active")
        assert account.billing_suspension is None
    assert [call.args[0] for call in agent_call.await_args_list] == [
        "account.suspend",
        "account.suspend",
        *([] if manual_succeeded else ["account.status", "account.unsuspend"]),
    ]


def test_paypal_and_bank_routes_are_scoped_by_role_owner_host_and_csrf(
    panel: TYPE_PANEL,
) -> None:
    owner, _, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    _configure(app)
    hidden_email = "other-client@example.test"
    reseller_email = "reseller@example.test"
    with Session(app.state.db) as db, db.begin():
        reseller = _client_session(db, email=reseller_email)
        reseller.role = "reseller"
        db.add(Reseller(user_id=reseller.id, php_allowed_versions=[], **LIMITS))
        db.flush()
        other = _client_session(db, email=hidden_email)
        other.reseller_id = reseller.id

    def client(email):
        return TestClient(
            app,
            base_url=PANEL,
            headers={
                "Cookie": f"{SESSION_COOKIE}={email}; {CSRF_COOKIE}=billing",
                CSRF_HEADER: "billing",
            },
        )

    root = f"/api/client/billing/invoices/{invoice_id}"
    for path in ("paypal", "paypal/capture", "paypal/cancel-subscription"):
        assert client(hidden_email).post(f"{root}/{path}").status_code == 404
        assert client(reseller_email).post(f"{root}/{path}").status_code == 403
        assert (
            owner.post(f"{root}/{path}", headers={CSRF_HEADER: "wrong"}).status_code
            == 403
        )
    assert (
        client(hidden_email).get("/api/client/billing").json()["invoices"]["items"]
        == []
    )
    assert client(reseller_email).get("/api/client/billing").status_code == 403
    admin_path = f"/api/admin/billing/invoices/{invoice_id}/bank-payment"
    transfer = {"reference": "bank-789", "amount_cents": "1100", "currency": "USD"}
    wrong_host = TestClient(app, base_url=PANEL, headers=ADMIN_HEADERS)
    assert wrong_host.post(admin_path, json=transfer).status_code in (403, 404)
    assert (
        admin.post(
            admin_path, json=transfer, headers={CSRF_HEADER: "wrong"}
        ).status_code
        == 403
    )


def test_correction_pending_excludes_renewal_from_dunning(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, account_id, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    settings = app.state.settings
    settings.billing_bank_instructions = "Use the invoice number."
    _enable_live_dunning(panel)
    policy_path = "/api/admin/billing/settings"
    rules = admin.get("/api/admin/billing").json()["settings"]
    rules.pop("suspension_enabled_on")
    rules.pop("enabled_since")
    assert admin.put(policy_path, json=rules | {"reminders_enabled": True}).is_success
    with Session(app.state.db) as db, db.begin():
        invoice = db.get_one(BillingInvoice, invoice_id)
        invoice.test_mode = False
        db.add(
            CheckoutAttempt(
                token="open-stripe-checkout",
                invoice_id=invoice_id,
                test_mode=False,
                started_at=auth.utcnow(),
            )
        )
        assert billing_dunning.notice_pending(db, invoice_id, invoice.customer_email)

    result = admin.post(
        f"/api/admin/billing/invoices/{invoice_id}/correct",
        json={
            "currency": "USD",
            "subtotal_cents": 1400,
            "previous_currency": "USD",
            "previous_subtotal_cents": 1000,
        },
    )
    assert result.status_code == 409 and "correction is pending" in result.text
    agent_call = AsyncMock(side_effect=AssertionError("unexpected agent call"))
    monkeypatch.setattr(app.state.agent, "call", agent_call)
    overdue = auth.utcnow().date() + timedelta(days=6)
    with Session(app.state.db) as db:
        billing_dunning.queue_reminders(db, settings, overdue)
        billing_dunning.reconcile(
            db, app.state.agent, settings, db_path(settings.db_url), overdue, 0
        )
        with db.begin():
            invoice = db.get_one(BillingInvoice, invoice_id)
            assert invoice.cancel_requested_at is not None and invoice.voided_at is None
            assert not billing_dunning.notice_pending(
                db, invoice_id, invoice.customer_email
            )
            assert db.get_one(Account, account_id).status == "active"
            assert (
                db.scalar(
                    select(OutboxEmail.id).where(
                        OutboxEmail.template == "billing_reminder"
                    )
                )
                is None
            )
    agent_call.assert_not_awaited()


@pytest.mark.parametrize("suspend_committed", [True, False])
def test_lost_billing_transition_replies_converge_after_policy_disabled(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, suspend_committed: bool
) -> None:
    _, account_id, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    settings = app.state.settings
    settings.billing_bank_instructions = "Use the invoice number."
    _enable_live_dunning(panel)
    with Session(app.state.db) as db, db.begin():
        db.get_one(BillingInvoice, invoice_id).test_mode = False

    actual = False

    async def remote(op, params):
        nonlocal actual
        assert params == {"user": "renewal"}
        if op == "account.status":
            return {"suspended": actual}
        assert op in ("account.suspend", "account.unsuspend")
        actual = op == "account.suspend" and suspend_committed
        raise AgentTimeoutError("lost agent reply")

    agent_call = AsyncMock(side_effect=remote)
    monkeypatch.setattr(app.state.agent, "call", agent_call)
    overdue = auth.utcnow().date() + timedelta(days=6)

    def reconcile(expected_status: str, expected_pending: str | None) -> None:
        with Session(app.state.db) as db:
            billing_dunning.reconcile(
                db, app.state.agent, settings, db_path(settings.db_url), overdue, 0
            )
            account = db.get_one(Account, account_id)
            assert (account.status, account.billing_suspension) == (
                expected_status,
                expected_pending,
            )

    reconcile("active", "suspending")
    rules = admin.get("/api/admin/billing").json()["settings"]
    rules.pop("suspension_enabled_on")
    rules.pop("enabled_since")
    assert admin.put(
        "/api/admin/billing/settings", json=rules | {"suspend_overdue": False}
    ).is_success
    if suspend_committed:
        reconcile("suspended", "suspended")
    else:
        reconcile("active", None)

    response = admin.post(
        f"/api/admin/billing/invoices/{invoice_id}/bank-payment",
        json={"reference": "cleared-debt", "amount_cents": "1100", "currency": "USD"},
    )
    assert response.status_code == 204, response.text
    if suspend_committed:
        reconcile("suspended", "resuming")
    reconcile("active", None)
    assert not actual
    assert [call.args[0] for call in agent_call.await_args_list] == [
        "account.suspend",
        "account.status",
        *(["account.unsuspend", "account.status"] if suspend_committed else []),
    ]


@pytest.mark.parametrize(
    "capture_status", [None, "COMPLETED", "PENDING", "UNKNOWN", "MISMATCH", "STALE"]
)
def test_admin_paypal_recovery_verifies_missing_order_and_capture(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, capture_status: str | None
) -> None:
    client, _, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    _configure(app)
    app.state.settings.billing_bank_instructions = "Use the invoice number."
    with Session(app.state.db) as db, db.begin():
        db.add(
            PayPalCheckout(
                token="lost-capture",
                invoice_id=invoice_id,
                test_mode=True,
                state="capturing",
                provider_id=ORDER,
                capture_id=CAPTURE if capture_status == "PENDING" else None,
                started_at=auth.utcnow() - timedelta(days=5),
            )
        )

    calls = []

    def remote(_self, method, path, *args, **kwargs):
        calls.append(path.split("?")[0])
        assert method == "GET"
        if path == f"/v2/checkout/orders/{ORDER}":
            raise paypal.Refused({"RESOURCE_NOT_FOUND"}, 404)
        if path.startswith("/v1/reporting/transactions?"):
            if capture_status == "STALE":
                return {
                    "page": 1,
                    "total_pages": 0,
                    "total_items": 0,
                    "end_date": "2020-01-01T00:00:00Z",
                }
            return {
                "transaction_details": []
                if capture_status is None
                else [
                    {
                        "transaction_info": {
                            "custom_field": "lost-capture",
                            "transaction_id": CAPTURE,
                        }
                    }
                ],
                "page": 1,
                "total_pages": 1,
                "total_items": int(capture_status is not None),
            }
        assert path == f"/v2/payments/captures/{CAPTURE}"
        if capture_status == "UNKNOWN":
            raise paypal.Unavailable("lookup unavailable")
        return {
            "id": CAPTURE,
            "status": "COMPLETED" if capture_status == "MISMATCH" else capture_status,
            "amount": MONEY | {"value": "10.00"}
            if capture_status == "MISMATCH"
            else MONEY,
        }

    monkeypatch.setattr(paypal.PayPal, "request", remote)
    endpoint = f"/api/admin/billing/invoices/{invoice_id}/recover-paypal-capture"
    assert client.post(endpoint).status_code in (403, 404)
    wrong_host = TestClient(app, base_url=PANEL, headers=ADMIN_HEADERS)
    assert wrong_host.post(endpoint).status_code in (403, 404)
    assert admin.post(endpoint, headers={CSRF_HEADER: "wrong"}).status_code == 403
    assert calls == []
    response = admin.post(endpoint)
    expected = {"PENDING": 409, "UNKNOWN": 503, "MISMATCH": 409, "STALE": 409}.get(
        capture_status or "", 204
    )
    assert response.status_code == expected, response.text
    expected_calls = [
        f"/v2/checkout/orders/{ORDER}",
        *([] if capture_status == "PENDING" else ["/v1/reporting/transactions"]),
    ]
    if capture_status is None:
        expected_calls.append(f"/v2/checkout/orders/{ORDER}")
    elif capture_status != "STALE":
        expected_calls.append(f"/v2/payments/captures/{CAPTURE}")
    assert calls == expected_calls
    with Session(app.state.db) as db:
        attempt = db.get_one(PayPalCheckout, "lost-capture")
        invoice = db.get_one(BillingInvoice, invoice_id)
        assert (attempt.state == "closed") == (expected == 204)
        assert (invoice.paid_at is not None) == (capture_status == "COMPLETED")
        audit = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "billing.paypal_capture_recovered"
            )
        )
        if expected == 204 or capture_status == "MISMATCH":
            assert audit is not None and audit.user_id is not None
            assert (
                audit.details["outcome"]
                == {
                    None: "released",
                    "COMPLETED": "capture_recorded",
                    "MISMATCH": "capture_requires_review",
                }[capture_status]
            )
        else:
            assert audit is None
    assert _view(client)["can_pay_bank"] == (capture_status is None)


@pytest.mark.parametrize(
    "history", ["paid", "empty", "unreachable", "pending", "malformed"]
)
def test_dunning_checks_paypal_subscription_history_before_suspension(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, history: str
) -> None:
    client, account_id, invoice_id = _upcoming_renewal(panel)
    app, _, _ = panel
    settings = app.state.settings
    _enable_live_dunning(panel)
    now = auth.utcnow()
    due = now.date() - timedelta(days=6)
    with Session(app.state.db) as db, db.begin():
        invoice = db.get_one(BillingInvoice, invoice_id)
        invoice.test_mode = False
        invoice.due_on = invoice.renewal_due_on = invoice.period_start = due
        invoice.period_end = due + timedelta(days=30)
        db.add(
            PayPalCheckout(
                token="renewal-subscription",
                invoice_id=invoice_id,
                subscription_account_id=account_id,
                test_mode=False,
                state="active",
                provider_id=SUBSCRIPTION,
                started_at=now - timedelta(days=10),
            )
        )

    calls = []
    paid_time = datetime.combine(due, datetime.min.time(), UTC)

    def remote(_self, method, path, *args, **kwargs):
        if path.endswith("verify-webhook-signature"):
            return {"verification_status": "SUCCESS"}
        calls.append(path)
        assert method == "GET"
        assert (
            urlsplit(path).path
            == f"/v1/billing/subscriptions/{SUBSCRIPTION}/transactions"
        )
        query = parse_qs(urlsplit(path).query)
        assert datetime.fromisoformat(query["start_time"][0]) <= paid_time
        assert datetime.fromisoformat(query["end_time"][0]) > paid_time
        if history == "unreachable":
            raise paypal.Unavailable("provider unavailable")
        if history == "malformed":
            return {"total_items": 1}
        transactions = (
            []
            if history == "empty"
            else [
                {
                    "id": "MISSED-SALE",
                    "time": paid_time.isoformat(),
                    "status": "COMPLETED" if history == "paid" else "PENDING",
                    "amount_with_breakdown": {"gross_amount": MONEY},
                }
            ]
        )
        return {
            "transactions": transactions,
            "total_items": len(transactions),
            "total_pages": 1,
        }

    monkeypatch.setattr(paypal.PayPal, "request", remote)

    async def agent_remote(op, params):
        assert history == "empty" and calls
        assert op == "account.suspend" and params == {"user": "renewal"}
        return {"suspended": True}

    agent_call = AsyncMock(side_effect=agent_remote)
    monkeypatch.setattr(app.state.agent, "call", agent_call)
    with Session(app.state.db) as db:
        billing_dunning.reconcile(
            db,
            app.state.agent,
            settings,
            db_path(settings.db_url),
            now.date() + timedelta(days=6),
            0,
        )
        account = db.get_one(Account, account_id)
        assert account.status == ("suspended" if history == "empty" else "active")
        assert (db.get_one(BillingInvoice, invoice_id).paid_at is not None) == (
            history == "paid"
        )
    assert len(calls) == 1
    assert agent_call.await_count == (1 if history == "empty" else 0)
    if history == "paid":
        sale = _event(
            "PAYMENT.SALE.COMPLETED",
            {
                "id": "MISSED-SALE",
                "state": "completed",
                "billing_agreement_id": SUBSCRIPTION,
                "create_time": paid_time.isoformat(),
                "amount": {"currency": "USD", "total": "11.00"},
            },
            "WH-RECOVERED-SALE",
        )
        assert client.post(WEBHOOK, content=sale, headers=SIGNATURE).status_code == 204
        with Session(app.state.db) as db:
            payment = db.scalars(select(BillingEntry)).one()
            assert payment.reference == "MISSED-SALE" and not payment.needs_review


def test_unapplied_paypal_refund_preserves_bank_payment_refund_allowance(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    _configure(app)
    monkeypatch.setattr(
        paypal.PayPal,
        "request",
        lambda *args, **kwargs: {"verification_status": "SUCCESS"},
    )
    prefix = f"/api/admin/billing/invoices/{invoice_id}"
    response = admin.post(
        f"{prefix}/bank-payment",
        json={"reference": CAPTURE, "amount_cents": "1100", "currency": "USD"},
    )
    assert response.status_code == 204, response.text
    with Session(app.state.db) as db, db.begin():
        db.add(
            PayPalCheckout(
                token="closed-order",
                invoice_id=invoice_id,
                test_mode=True,
                state="closed",
                provider_id=ORDER,
                started_at=auth.utcnow(),
            )
        )
    for kind, resource in [
        (
            "PAYMENT.CAPTURE.COMPLETED",
            {
                "id": CAPTURE,
                "status": "COMPLETED",
                "amount": MONEY,
                "supplementary_data": {"related_ids": {"order_id": ORDER}},
            },
        ),
        (
            "PAYMENT.CAPTURE.REFUNDED",
            {
                "id": "UNAPPLIED-REFUND",
                "status": "COMPLETED",
                "amount": MONEY,
                "capture_id": CAPTURE,
            },
        ),
    ]:
        assert (
            client.post(
                WEBHOOK,
                content=_event(kind, resource, kind.replace(".", "-")),
                headers=SIGNATURE,
            ).status_code
            == 204
        )

    with Session(app.state.db) as db, db.begin():
        review = db.scalar(
            select(BillingEntry).where(BillingEntry.reference == "UNAPPLIED-REFUND")
        )
        assert (
            review is not None
            and review.needs_review
            and review.related_reference == CAPTURE
        )
        # An existing manual refund predates per-payment references.
        db.add(
            BillingEntry(
                invoice_id=invoice_id,
                kind="refund",
                method="manual",
                reference="legacy-refund",
                test_mode=True,
                currency="USD",
                amount_cents=100,
                created_at=auth.utcnow(),
            )
        )
    refund = {
        "kind": "refund",
        "reference": "bank-refund",
        "amount_cents": "1000",
        "currency": "USD",
        "note": "Bank refund",
    }
    for _ in range(2):
        result = admin.post(f"{prefix}/adjustments", json=refund)
        assert result.status_code == 204, result.text
    assert (
        admin.post(
            f"{prefix}/adjustments",
            json=refund | {"reference": "extra-refund", "amount_cents": "1"},
        ).status_code
        == 409
    )
    with Session(app.state.db) as db:
        item = db.scalars(
            select(BillingEntry).where(BillingEntry.reference == "bank-refund")
        ).one()
        assert item.related_reference == CAPTURE


def test_paypal_subscription_status_uses_provider_time(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, account_id, invoice_id = _upcoming_renewal(panel)
    app, _, _ = panel
    monkeypatch.setattr(
        paypal.PayPal,
        "request",
        lambda *args, **kwargs: {"verification_status": "SUCCESS"},
    )
    with Session(app.state.db) as db, db.begin():
        db.add(
            PayPalCheckout(
                token="subscription-order",
                invoice_id=invoice_id,
                subscription_account_id=account_id,
                test_mode=True,
                state="active",
                provider_id=SUBSCRIPTION,
                started_at=auth.utcnow(),
            )
        )

    def send(state: str, sequence: int, *, resource_time: str | None = None) -> None:
        payload = {
            "id": f"WH-STATUS-{sequence}",
            "event_type": f"BILLING.SUBSCRIPTION.{state}",
            "create_time": f"2027-01-05T00:{sequence:02d}:00Z",
            "resource": {"id": SUBSCRIPTION},
        }
        if resource_time is not None:
            payload["resource"]["status_update_time"] = resource_time
        result = client.post(WEBHOOK, content=json.dumps(payload), headers=SIGNATURE)
        assert result.status_code == 204, result.text

    send("SUSPENDED", 3, resource_time="2027-01-05T00:04:00+00:00")
    send("ACTIVATED", 2)
    send("CANCELLED", 5, resource_time="2027-01-04T19:01:00-05:00")
    assert _view(client)["subscription_status"] == "suspended"
    send("ACTIVATED", 6)
    send("SUSPENDED", 4)
    assert _view(client)["subscription_status"] == "active"
    with Session(app.state.db) as db:
        assert db.get_one(
            PayPalCheckout, "subscription-order"
        ).subscription_status_at == datetime(2027, 1, 5, 0, 6)
