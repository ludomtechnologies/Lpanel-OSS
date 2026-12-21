import asyncio
import json
from datetime import date, datetime, timedelta
from hmac import digest
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from conftest import FakeAgent
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_orders import (
    ADMIN,
    ADMIN_HEADERS,
    ORDERS,
    OWNER_PASSWORD,
    PANEL,
    SIGNUP,
    SIGNUP_DATA,
    SYSTEM_INFO,
    TYPE_PANEL,
    confirmation_client,
    panel,
    redeem,
    signup_headers,
    verification_tokens,
)

from lpanel.db import db_path
from lpanel.models import (
    Account,
    AuditLog,
    BillingInvoice,
    BillingSchedule,
    CheckoutAttempt,
    Job,
    Order,
    PendingSignup,
    Plan,
    Setting,
    StripeEvent,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import (
    auth,
    billing,
    billing_domains,
    billing_worker,
    checkout_attempts,
    jobs,
    orders,
    sites,
    stripe,
)

WEBHOOK = "/api/billing/stripe/webhook"
FIXTURE = Path(__file__).parent / "fixtures/billing/checkout_completed.json"
SECRET = "whsec_testbilling"
__all__ = ["panel"]


def _enable(panel: TYPE_PANEL, *, require_approval: bool) -> None:
    app, _, admin = panel
    app.state.settings.stripe_secret_key = SecretStr("sk_test_billing")
    app.state.settings.stripe_webhook_secret = SecretStr(SECRET)
    result = admin.put(
        "/api/admin/billing/settings",
        json={
            "enabled": True,
            "tax_basis_points": 1000,
            "require_approval": require_approval,
        },
    )
    assert result.status_code == 200


def _signed(body: bytes, timestamp: int, secret: str = SECRET) -> dict[str, str]:
    sig = digest(secret.encode(), str(timestamp).encode() + b"." + body, "sha256").hex()
    return {"Stripe-Signature": f"t={timestamp},v1={'0' * 64},v1={sig}"}


def _client_session(db: Session, *, email: str) -> User:
    owner = User(role="client", email=email, password_hash="unused", name="Billing")
    db.add(owner)
    db.flush()
    db.add(
        LoginSession(
            user_id=owner.id,
            token_hash=auth.token_hash(email),
            csrf_token="billing",
            ip="192.0.2.9",
            user_agent="",
            expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
        )
    )
    return owner


def _create_renewal(panel: TYPE_PANEL) -> tuple[TestClient, int, int]:
    _enable(panel, require_approval=True)
    app, _, _ = panel
    email = "renewal@example.test"
    with Session(app.state.db) as db, db.begin():
        owner = _client_session(db, email=email)
        plan = db.scalars(select(Plan)).one()
        plan.price_cents = 1000
        account = Account(owner_user_id=owner.id, plan_id=plan.id, username="renewal")
        db.add(account)
        db.flush()
        account_id = account.id
        today = auth.utcnow().date()
        db.add(
            BillingSchedule(
                account_id=account_id, anchor_day=today.day, next_due_on=today
            )
        )
    with Session(app.state.db) as db:
        billing.generate_renewals(db, app.state.settings, auth.utcnow())
        invoice_id = db.scalars(select(BillingInvoice.id)).one()
    client = TestClient(
        app,
        base_url=PANEL,
        headers={
            "Cookie": f"{SESSION_COOKIE}={email}; {CSRF_COOKIE}=billing",
            CSRF_HEADER: "billing",
        },
    )
    return client, account_id, invoice_id


def _mock_checkout(monkeypatch: pytest.MonkeyPatch, before_reply=lambda: None) -> dict:
    event = json.loads(FIXTURE.read_bytes())
    obj = event["data"]["object"]

    def fake_request(self, method, path, fields, key=None):
        if path == "customers":
            return {"id": obj["customer"], "livemode": False}
        assert path == "checkout/sessions"
        before_reply()
        obj["client_reference_id"] = fields["client_reference_id"]
        obj["metadata"]["lpanel_attempt"] = fields["metadata[lpanel_attempt]"]
        obj["amount_total"] = int(fields["line_items[0][price_data][unit_amount]"])
        obj["currency"] = fields["line_items[0][price_data][currency]"]
        return obj | {
            "status": "open",
            "payment_status": "unpaid",
            "url": "https://checkout.stripe.com/c/pay",
        }

    monkeypatch.setattr(stripe.Stripe, "request", fake_request)
    return event


def _send_event(client: TestClient, event: dict, secret: str = SECRET) -> int:
    body = json.dumps(event).encode()
    return client.post(
        WEBHOOK,
        content=body,
        headers=_signed(body, stripe.epoch(auth.utcnow()), secret),
    ).status_code


@pytest.mark.parametrize(
    ("replies", "expected", "released"),
    [
        pytest.param([(400, "invalid_request_error")], [422], True, id="bad-request"),
        pytest.param([(401, "invalid_request_error")], [422], True, id="unauthorized"),
        pytest.param([(403, "invalid_request_error")], [422], True, id="forbidden"),
        pytest.param(
            [(404, "invalid_request_error")], [422], True, id="missing-customer"
        ),
        pytest.param([(400, "idempotency_error")], [503], False, id="idempotency"),
        pytest.param([(409, "invalid_request_error")], [503], False, id="conflict"),
        pytest.param(
            [(408, "invalid_request_error")], [503], False, id="timeout-status"
        ),
        pytest.param([(500, "api_error")], [503], False, id="stripe-failure"),
        pytest.param([None], [503], False, id="connection-timeout"),
        pytest.param([(400, None)], [503], False, id="malformed-response"),
        pytest.param(
            [None, (400, "invalid_request_error")],
            [503, 422],
            True,
            id="lost-response-then-definitive-refusal",
        ),
    ],
)
def test_checkout_releases_definitive_refusals_and_retains_ambiguous_attempts(
    panel: TYPE_PANEL,
    monkeypatch: pytest.MonkeyPatch,
    replies: list[tuple[int, str | None] | None],
    expected: list[int],
    released: bool,
) -> None:
    app, _, admin = panel
    client, _, invoice_id = _create_renewal(panel)
    response = MagicMock()
    response.getheader.return_value = None
    connection = MagicMock()
    connection.getresponse.return_value.__enter__.return_value = response
    provider_replies = iter(replies)
    checkout_keys = []

    def request(method, path, body, headers):
        if path == "/v1/customers":
            response.status = 200
            response.read.return_value = b'{"id":"cus_customer","livemode":false}'
            return
        assert method == "POST" and path == "/v1/checkout/sessions"
        checkout_keys.append(headers["Idempotency-Key"])
        reply = next(provider_replies)
        if reply is None:
            raise TimeoutError
        response.status, error_type = reply
        response.read.return_value = (
            json.dumps({"error": {"type": error_type}}).encode()
            if error_type
            else b"not JSON"
        )

    connection.request.side_effect = request
    monkeypatch.setattr(stripe, "HTTPSConnection", lambda *args, **kwargs: connection)
    path = f"/api/client/billing/invoices/{invoice_id}/checkout"
    for status in expected:
        assert client.post(path).status_code == status
    assert len(set(checkout_keys)) == 1
    with Session(app.state.db) as db:
        attempt = db.scalars(select(CheckoutAttempt)).one()
        assert attempt.outcome == ("refused" if released else None)
        assert attempt.session_id is None
        actions = db.scalars(
            select(AuditLog.action)
            .where(AuditLog.details["attempt"].as_string() == attempt.token)
            .order_by(AuditLog.id)
        ).all()
        assert actions == [
            "billing.checkout_reserved",
            *(["billing.checkout_retried"] if len(expected) > 1 else []),
            *(["billing.checkout_refused"] if released else []),
        ]
    corrected = admin.post(
        f"/api/admin/billing/invoices/{invoice_id}/correct",
        json={
            "currency": "USD",
            "subtotal_cents": 1200,
            "previous_currency": "USD",
            "previous_subtotal_cents": 1000,
        },
    )
    assert corrected.status_code == (204 if released else 409)


def test_checkout_serializes_concurrent_provider_dispatch(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _, _ = panel
    client, _, invoice_id = _create_renewal(panel)
    checkout_url = f"/api/client/billing/invoices/{invoice_id}/checkout"
    checkout_keys = []

    def request(self, method, path, fields, key=None):
        if path == "customers":
            return {"id": "cus_customer", "livemode": False}
        assert path == "checkout/sessions"
        checkout_keys.append(key)
        with Session(app.state.db) as db:
            attempt = checkout_attempts.active(db, invoice_id)
            assert attempt is not None and attempt.session_id is None
            assert db.scalar(
                select(AuditLog.id).where(
                    AuditLog.action == "billing.checkout_reserved"
                )
            )
        assert client.post(checkout_url).status_code == 503
        raise stripe.StripeRequestRefused

    monkeypatch.setattr(stripe.Stripe, "request", request)
    assert client.post(checkout_url).status_code == 422
    assert len(checkout_keys) == 1
    with Session(app.state.db) as db:
        assert checkout_attempts.active(db, invoice_id) is None
        assert db.scalars(select(CheckoutAttempt)).one().outcome == "refused"


@pytest.mark.parametrize("session_outcome", ["paid", "expired"])
def test_delete_waits_for_renewal_checkout_and_preserves_invoice_history(
    panel: TYPE_PANEL,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    session_outcome: str,
) -> None:
    app, _, admin = panel
    client, account_id, invoice_id = _create_renewal(panel)
    account_path = f"/api/admin/accounts/{account_id}"
    invoice_path = f"/api/client/billing/invoices/{invoice_id}"

    def request_deletion() -> None:
        response = admin.delete(account_path)
        assert response.status_code == 409, response.text
        assert "settle or expire" in response.json()["detail"]
        assert fake_agent.calls == []

    event = _mock_checkout(monkeypatch, request_deletion)
    assert client.post(f"{invoice_path}/checkout").status_code == 409
    request_deletion()
    with Session(app.state.db) as db:
        account = db.get_one(Account, account_id)
        assert account.billing_cancel_requested_at is not None
        assert not account.deletion_pending
        attempt = checkout_attempts.active(db, invoice_id)
        assert (
            attempt is not None and attempt.session_id == event["data"]["object"]["id"]
        )
    if session_outcome == "expired":
        event["type"] = "checkout.session.expired"
        event["id"] = "evt_billingexpired"
        event["data"]["object"].update(status="expired", payment_status="unpaid")
    assert _send_event(client, event) == 204
    assert client.post(f"{invoice_path}/checkout").status_code == 409
    with Session(app.state.db) as db:
        with db.begin():
            next_due = db.get_one(BillingSchedule, account_id).next_due_on
        billing.generate_renewals(
            db, app.state.settings, datetime.combine(next_due, datetime.min.time())
        )
        assert db.scalars(select(BillingInvoice.id)).all() == [invoice_id]

    async def delete_account() -> None:
        dispatched, finish = asyncio.Event(), asyncio.Event()

        async def agent_reply() -> dict:
            dispatched.set()
            await finish.wait()
            return {"ok": True, "result": {"user": "renewal", "deleted": True}}

        fake_agent.queue_response(agent_reply())
        async with fake_agent.serve():
            deleting = asyncio.create_task(
                asyncio.to_thread(admin.delete, account_path)
            )
            try:
                await asyncio.wait_for(dispatched.wait(), 5)
                renewed = await asyncio.to_thread(
                    client.post, f"{invoice_path}/checkout"
                )
                assert renewed.status_code == 409
            finally:
                finish.set()
            response = await deleting
            assert response.status_code == 204, response.text

    asyncio.run(delete_account())
    assert client.post(f"{invoice_path}/checkout").status_code == 409
    (invoice,) = client.get("/api/client/billing").json()["invoices"]["items"]
    assert invoice["status"] == ("paid" if session_outcome == "paid" else "void")
    assert not invoice["payable"]
    assert invoice["paid_needs_refund"] == (session_outcome == "paid")
    assert admin.get("/api/admin/billing").json()["refund_alerts"] == int(
        session_outcome == "paid"
    )
    assert client.get(f"{invoice_path}/pdf").status_code == 200
    with Session(app.state.db) as db:
        saved = db.get_one(BillingInvoice, invoice_id)
        assert saved.account_id == account_id and saved.total_cents == 1100
        assert db.get(Account, account_id) is None
        assert db.get(BillingSchedule, account_id) is None
        voided = db.scalar(
            select(AuditLog).where(AuditLog.action == "billing.invoice_voided")
        )
        assert (voided is not None) == (session_outcome == "expired")


@pytest.mark.parametrize("deleted", [False, True])
def test_unavailable_account_refuses_checkout_and_flags_existing_payment(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, deleted: bool
) -> None:
    app, _, _ = panel
    client, account_id, invoice_id = _create_renewal(panel)
    path = f"/api/client/billing/invoices/{invoice_id}/checkout"
    event = _mock_checkout(monkeypatch)
    assert client.post(path).status_code == 200
    with Session(app.state.db) as db, db.begin():
        account = db.get_one(Account, account_id)
        if deleted:
            db.delete(account)
        else:
            account.deletion_pending = True
    (invoice,) = client.get("/api/client/billing").json()["invoices"]["items"]
    assert not invoice["payable"]
    assert client.post(path).status_code == 409
    assert _send_event(client, event) == 204
    with Session(app.state.db) as db:
        assert db.get_one(BillingInvoice, invoice_id).paid_needs_refund
        assert db.get(StripeEvent, event["id"]) is not None


@pytest.mark.parametrize(
    ("currency", "cents"),
    [
        ("JPY", 5001),
        ("ISK", 1001),
        ("UGX", 1001),
        ("USD", 40),
        ("USD", 999_999_999_999),
        ("ZZZ", 1000),
    ],
)
def test_invalid_taxed_total_or_currency_is_rejected(currency: str, cents: int) -> None:
    with pytest.raises(stripe.StripeError):
        billing.invoice_tax(cents, currency, 1000)


def test_invalid_plan_cannot_be_used_to_confirm_signup(panel: TYPE_PANEL) -> None:
    app, landing, admin = panel
    with Session(app.state.db) as db, db.begin():
        plan = db.scalars(select(Plan)).one()
        plan.currency, plan.price_cents = "JPY", 5001
        plan_id, revision = plan.id, plan.revision
    headers = signup_headers(landing)
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    (token,) = verification_tokens(app)
    _enable(panel, require_approval=True)
    rejected = admin.patch(
        f"/api/admin/plans/{plan_id}", json={"revision": revision, "price_cents": 6001}
    )
    assert rejected.status_code == 409 and "whole-unit" in rejected.json()["detail"]
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 409
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, token).status_code == 409
    with Session(app.state.db) as db:
        assert db.scalars(select(BillingInvoice)).all() == []
        assert db.scalars(select(Order)).all() == []
        assert (
            db.scalars(select(PendingSignup)).one().plan_snapshot["price_cents"] == 5001
        )
    fixed = admin.patch(
        f"/api/admin/plans/{plan_id}", json={"revision": revision, "price_cents": 6000}
    )
    assert fixed.status_code == 200, fixed.text
    assert landing.post(SIGNUP, json=SIGNUP_DATA, headers=headers).status_code == 202
    assert redeem(client, csrf, verification_tokens(app)[-1]).status_code == 204
    with Session(app.state.db) as db:
        invoice = db.scalars(select(BillingInvoice)).one()
        assert (invoice.currency, invoice.total_cents) == ("JPY", 6600)
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, plan_id).price_cents = 6001
    for email in (SIGNUP_DATA["email"], "new@example.test"):
        response = landing.post(
            SIGNUP, json=SIGNUP_DATA | {"email": email}, headers=headers
        )
        assert response.status_code == 409


def _sign_up_client(panel: TYPE_PANEL) -> tuple[TestClient, dict[str, str]]:
    app, landing, _ = panel
    assert (
        landing.post(
            SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing)
        ).status_code
        == 202
    )
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, token).status_code == 204
    assert (
        client.post(
            "/api/auth/login",
            json={
                "identifier": SIGNUP_DATA["email"].strip().lower(),
                "password": OWNER_PASSWORD,
            },
            headers=csrf,
        ).status_code
        == 200
    )
    return client, {CSRF_HEADER: client.cookies[CSRF_COOKIE]}


@pytest.mark.parametrize("session_outcome", ["paid", "expired"])
def test_reject_order_closes_payment_admission_until_admin_retries(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, session_outcome: str
) -> None:
    app, _, admin = panel
    _enable(panel, require_approval=False)
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(Plan)).one().price_cents = 1000
    client, csrf = _sign_up_client(panel)
    (order,) = admin.get(ORDERS).json()
    order_path = f"{ORDERS}/{order['id']}"
    decision = {"revision": order["revision"]}
    (invoice,) = client.get("/api/client/billing").json()["invoices"]["items"]
    checkout = f"/api/client/billing/invoices/{invoice['id']}/checkout"
    event = _mock_checkout(monkeypatch)
    assert client.post(checkout, headers=csrf).status_code == 200
    waiting = admin.post(f"{order_path}/reject", json=decision)
    assert waiting.status_code == 409 and "settle or expire" in waiting.json()["detail"]
    assert client.post(checkout, headers=csrf).status_code == 409
    with Session(app.state.db) as db, db.begin():
        saved = db.scalars(select(BillingInvoice)).one()
        assert saved.cancel_requested_at is not None
        saved.domain_verified_at = auth.utcnow()
        assert db.scalar(
            select(AuditLog).where(AuditLog.action == "order.reject_requested")
        )
    if session_outcome == "expired":
        event["type"] = "checkout.session.expired"
        event["data"]["object"].update(status="expired", payment_status="unpaid")
    assert _send_event(client, event) == 204
    assert client.post(checkout, headers=csrf).status_code == 409
    assert admin.get(ORDERS).json()[0]["revision"] == decision["revision"]
    assert admin.post(f"{order_path}/approve", json=decision).status_code == 409
    billing_worker.process_paid_orders(
        app.state.db,
        app.state.settings,
        app.state.agent,
        db_path(app.state.settings.db_url),
        app.state.license,
    )
    assert admin.post(f"{order_path}/reject", json=decision).status_code == 204
    with Session(app.state.db) as db:
        assert db.scalars(select(Order)).one().status == "rejected"
        assert db.scalars(select(Job)).all() == []
        saved = db.scalars(select(BillingInvoice)).one()
        assert not saved.auto_approve
        assert saved.paid_needs_refund == (session_outcome == "paid")
        assert billing.status(saved) == (
            "paid" if session_outcome == "paid" else "void"
        )


def test_large_idr_plan_price_is_invoiced_at_signup_and_renewal(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _, admin = panel
    _enable(panel, require_approval=True)
    with Session(app.state.db) as db:
        plan = db.scalars(select(Plan)).one()
        plan_id, revision = plan.id, plan.revision
    response = admin.patch(
        f"/api/admin/plans/{plan_id}",
        json={"revision": revision, "currency": "IDR", "price_cents": 100_000_000},
    )
    assert response.status_code == 200, response.text
    client, csrf = _sign_up_client(panel)
    (row,) = client.get("/api/client/billing").json()["invoices"]["items"]
    checkout = f"/api/client/billing/invoices/{row['id']}/checkout"
    event = _mock_checkout(monkeypatch)
    assert client.post(checkout, headers=csrf).status_code == 200
    assert event["data"]["object"]["amount_total"] == 110_000_000
    now = auth.utcnow()
    with Session(app.state.db) as db, db.begin():
        invoice = db.scalars(select(BillingInvoice)).one()
        account = Account(
            owner_user_id=invoice.owner_id, plan_id=plan_id, username="renewal"
        )
        db.add(account)
        db.flush()
        db.add(
            BillingSchedule(
                account_id=account.id, anchor_day=now.day, next_due_on=now.date()
            )
        )
    with Session(app.state.db) as db:
        billing.generate_renewals(db, app.state.settings, now)
        renewal = db.scalars(
            select(BillingInvoice).where(BillingInvoice.renewal_due_on.is_not(None))
        ).one()
        assert (renewal.currency, renewal.total_cents) == ("IDR", 110_000_000)
    assert stripe.checkout_amount(999_999_999_999, "IDR") == 999_999_999_999


def test_admin_corrects_unpayable_order_invoice_before_checkout(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _, admin = panel
    _enable(panel, require_approval=True)
    with Session(app.state.db) as db, db.begin():
        plan = db.scalars(select(Plan)).one()
        plan.currency, plan.price_cents = "JPY", 6000
    client, csrf = _sign_up_client(panel)
    with Session(app.state.db) as db, db.begin():
        invoice = db.scalars(select(BillingInvoice)).one()
        invoice_id = invoice.id
        invoice.subtotal_cents, invoice.total_cents = 6001, 6601

    correction = {
        "currency": "JPY",
        "subtotal_cents": 6000,
        "previous_currency": "JPY",
        "previous_subtotal_cents": 6001,
    }
    path = f"/api/admin/billing/invoices/{invoice_id}/correct"
    checkout = f"/api/client/billing/invoices/{invoice_id}/checkout"
    assert (
        TestClient(app, base_url=PANEL, headers=ADMIN_HEADERS)
        .post(path, json=correction)
        .status_code
        == 403
    )
    assert (
        TestClient(app, base_url=ADMIN, headers={"Cookie": ADMIN_HEADERS["Cookie"]})
        .post(path, json=correction)
        .status_code
        == 403
    )
    (row,) = client.get("/api/client/billing").json()["invoices"]["items"]
    assert not row["payable"]
    assert client.post(checkout, headers=csrf).status_code == 422
    assert (
        admin.post(path, json=correction | {"subtotal_cents": 7001}).status_code == 422
    )
    assert admin.post(path, json=correction).status_code == 204
    assert admin.post(path, json=correction).status_code == 409
    row, original = client.get("/api/client/billing").json()["invoices"]["items"]
    assert original["id"] == str(invoice_id) and original["status"] == "void"
    assert original["total_cents"] == "6601" and not original["payable"]
    assert row["payable"] and row["total_cents"] == "6600"
    replacement = f"/api/client/billing/invoices/{row['id']}"
    assert b"JPY 66.00" in client.get(f"{replacement}/html").content
    event = _mock_checkout(monkeypatch)
    assert client.post(f"{replacement}/checkout", headers=csrf).status_code == 200
    assert event["data"]["object"]["amount_total"] == 66
    assert _send_event(client, event) == 204
    retry = correction | {"previous_subtotal_cents": 6000, "subtotal_cents": 7000}
    assert (
        admin.post(
            f"/api/admin/billing/invoices/{row['id']}/correct", json=retry
        ).status_code
        == 409
    )
    order = admin.get(ORDERS).json()[0]
    assert (
        admin.post(
            f"{ORDERS}/{order['id']}/approve", json={"revision": order["revision"]}
        ).status_code
        == 202
    )
    with Session(app.state.db) as db:
        audit = db.scalar(
            select(AuditLog).where(AuditLog.action == "billing.invoice_corrected")
        )
        assert (
            audit is not None
            and audit.user_id == 1
            and audit.target == f"invoice:{invoice_id}"
        )
        assert audit.details["replacement_invoice_id"] == int(row["id"])
        assert db.scalar(
            select(AuditLog.id).where(
                AuditLog.target == f"invoice:{invoice_id}",
                AuditLog.action == "billing.invoice_voided",
            )
        )
        assert db.scalar(
            select(AuditLog.id).where(
                AuditLog.target == f"invoice:{row['id']}",
                AuditLog.action == "billing.invoice_issued",
            )
        )


def test_invalid_renewal_preserves_due_date_and_does_not_starve_other_accounts(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable(panel, require_approval=True)
    app, _, _ = panel
    now = auth.utcnow()
    with Session(app.state.db) as db, db.begin():
        invalid = db.scalars(select(Plan)).one()
        invalid.currency, invalid.price_cents = "JPY", 5001
        good = Plan(
            slug="good",
            name="Good",
            description="",
            price_cents=1000,
            currency="USD",
            period="monthly",
            disk_mb=500,
            bandwidth_gb=4,
            max_sites=1,
            max_databases=0,
        )
        owner = _client_session(db, email="batch@example.test")
        db.add(good)
        db.flush()
        for plan, username in ((invalid, "badterms"), (good, "goodterms")):
            account = Account(
                owner_user_id=owner.id, plan_id=plan.id, username=username
            )
            db.add(account)
            db.flush()
            db.add(
                BillingSchedule(
                    account_id=account.id, anchor_day=now.day, next_due_on=now.date()
                )
            )
        invalid_plan_id = invalid.id
    monkeypatch.setattr(billing, "SCHEDULE_BATCH", 1)
    with Session(app.state.db) as db:
        cursor = billing.generate_renewals(db, app.state.settings, now)
        assert cursor > 0
    with Session(app.state.db) as db:
        assert db.scalars(select(BillingInvoice)).all() == []
        assert db.get_one(BillingSchedule, cursor).next_due_on == now.date()
    with Session(app.state.db) as db:
        assert billing.generate_renewals(db, app.state.settings, now, cursor) > cursor
    with Session(app.state.db) as db, db.begin():
        assert db.scalars(select(BillingInvoice)).one().currency == "USD"
        db.get_one(Plan, invalid_plan_id).price_cents = 5000
    with Session(app.state.db) as db:
        billing.generate_renewals(db, app.state.settings, now)
    with Session(app.state.db) as db:
        invoice = db.scalars(
            select(BillingInvoice).where(BillingInvoice.account_id == cursor)
        ).one()
        assert invoice.due_on == now.date() and invoice.total_cents == 5500


@pytest.mark.parametrize(
    ("start", "period", "anchor", "expected"),
    [
        (date(2027, 1, 31), "monthly", 31, date(2027, 2, 28)),
        (date(2027, 2, 28), "monthly", 31, date(2027, 3, 31)),
        (date(2028, 2, 29), "yearly", 29, date(2029, 2, 28)),
        (date(2031, 2, 28), "yearly", 29, date(2032, 2, 29)),
    ],
)
def test_period_end(start: date, period: str, anchor: int, expected: date) -> None:
    assert billing.period_end(start, period, anchor) == expected


def test_renewals_use_account_anniversary_and_snapshot_terms(panel: TYPE_PANEL) -> None:
    _enable(panel, require_approval=True)
    app, _, admin = panel
    engine = app.state.db
    with Session(engine) as db, db.begin():
        policy = db.get_one(Setting, billing.POLICY_KEY)
        policy.value = {
            "enabled": True,
            "tax_basis_points": 1000,
            "require_approval": True,
            "enabled_since": "2027-01-01",
        }
        plan = db.scalars(select(Plan)).one()
        plan.price_cents = 1005
        owner = User(
            role="client",
            email="billing@example.test",
            password_hash="unused",
            name="Billing",
            email_verified_at=datetime(2026, 1, 31),
        )
        db.add(owner)
        db.flush()
        account = Account(
            owner_user_id=owner.id,
            plan_id=plan.id,
            username="billtest",
            created_at=datetime(2026, 1, 31),
        )
        unfinished = Account(
            owner_user_id=owner.id,
            plan_id=plan.id,
            username="billpending",
            created_at=account.created_at,
        )
        order = Order(
            user_id=owner.id,
            plan_id=plan.id,
            plan_snapshot={},
            primary_domain="unfinished.example.test",
            status="failed",
        )
        db.add_all([account, unfinished, order])
        db.flush()
        db.add(
            Job(
                kind=orders.PROVISION,
                params={"order_id": order.id},
                result={"account_id": unfinished.id},
                status="failed",
            )
        )
        account_id = account.id
    now = datetime(2027, 1, 2)
    for _ in range(2):
        with Session(engine) as db:
            billing.generate_renewals(db, app.state.settings, now)
    with Session(engine) as db:
        invoice = db.scalars(select(BillingInvoice)).one()
        schedule = db.scalars(select(BillingSchedule)).one()
        assert invoice.period_start == date(2027, 1, 31)
        assert invoice.due_on == invoice.period_start == invoice.renewal_due_on
        assert invoice.subtotal_cents == 1005
        assert invoice.tax_cents == 101 and invoice.total_cents == 1106
        assert schedule.account_id == invoice.account_id == account_id
        assert schedule.next_due_on == invoice.period_end
        assert billing.invoice_number(invoice) == "INV-00000001"
        (totals,) = billing.dashboard(db, now.date())
        assert totals.upcoming_cents == totals.unpaid_cents == "1106"
    assert admin.get("/api/admin/billing").json()["totals"][0]["unpaid_cents"] == "1106"


@pytest.mark.parametrize(
    ("require_approval", "domain_conflict"),
    [
        pytest.param(False, False, id="automatic"),
        pytest.param(True, False, id="manual"),
        pytest.param(False, True, id="domain-conflict"),
    ],
)
def test_confirm_checkout_webhook_and_provision(
    panel: TYPE_PANEL,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    require_approval: bool,
    domain_conflict: bool,
) -> None:
    app, landing, admin = panel
    engine, settings = app.state.db, app.state.settings
    _enable(panel, require_approval=require_approval)
    with Session(engine) as db, db.begin():
        db.scalars(select(Plan)).one().price_cents = 1001
    sign_up = landing.post(SIGNUP, json=SIGNUP_DATA, headers=signup_headers(landing))
    assert sign_up.status_code == 202
    (token,) = verification_tokens(app)
    client, csrf = confirmation_client(app)
    assert redeem(client, csrf, token).status_code == 204
    signed_in = client.post(
        "/api/auth/login",
        json={
            "identifier": SIGNUP_DATA["email"].strip().lower(),
            "password": OWNER_PASSWORD,
        },
        headers=csrf,
    )
    assert signed_in.status_code == 200, signed_in.text
    csrf = {CSRF_HEADER: client.cookies[CSRF_COOKIE]}
    (row,) = client.get("/api/client/billing").json()["invoices"]["items"]
    invoice_path = f"/api/client/billing/invoices/{row['id']}"
    assert row["total_cents"] == "1101"
    assert (row["domain_proof"] is None) == require_approval
    assert client.get(f"{invoice_path}/pdf").content.startswith(b"%PDF-")
    assert b"USD 11.01" in client.get(f"{invoice_path}/html").content
    order = admin.get(ORDERS).json()[0]
    decision = {"revision": order["revision"]}
    assert (
        admin.post(f"{ORDERS}/{order['id']}/approve", json=decision).status_code == 409
    )

    with Session(engine) as db, db.begin():
        other = User(
            role="client",
            name="Other",
            email="other@example.test",
            password_hash="unused",
        )
        db.add(other)
        db.flush()
        db.add(
            LoginSession(
                user_id=other.id,
                token_hash=auth.token_hash("other"),
                csrf_token="other",
                ip="192.0.2.9",
                user_agent="",
                expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
            )
        )
    foreign_headers = {
        "Cookie": f"{SESSION_COOKIE}=other; {CSRF_COOKIE}=other",
        CSRF_HEADER: "other",
    }
    other_browser = TestClient(app, base_url=PANEL, headers=foreign_headers)
    assert other_browser.get("/api/client/billing").json()["invoices"]["items"] == []
    for format in ("pdf", "html"):
        assert other_browser.get(f"{invoice_path}/{format}").status_code == 404
    assert other_browser.post(f"{invoice_path}/checkout").status_code == 404
    assert other_browser.post(f"{invoice_path}/verify-domain").status_code == 404
    assert client.post(f"{invoice_path}/checkout").status_code == 403
    assert (
        TestClient(app, base_url=PANEL, headers=ADMIN_HEADERS)
        .get("/api/admin/billing")
        .status_code
        == 403
    )

    event = json.loads(FIXTURE.read_bytes())
    provider_session = event["data"]["object"]
    requests: list[str] = []

    def fake_request(self, method, path, fields, key=None):
        requests.append(path)
        if path == "customers":
            return {"id": provider_session["customer"], "livemode": False}
        if path == "billing_portal/sessions":
            assert fields["customer"] == provider_session["customer"]
            return {
                "customer": fields["customer"],
                "livemode": False,
                "url": "https://billing.stripe.com/p/session",
            }
        if path == "checkout/sessions":
            assert fields["line_items[0][price_data][unit_amount]"] == "1101"
            assert fields["customer"] == provider_session["customer"]
            provider_session["metadata"]["lpanel_attempt"] = fields[
                "metadata[lpanel_attempt]"
            ]
            provider_session["client_reference_id"] = fields["client_reference_id"]
            assert key == f"lpanel-checkout-{fields['metadata[lpanel_attempt]']}"
        else:
            assert path == f"checkout/sessions/{provider_session['id']}"
        return provider_session | {
            "status": "open",
            "payment_status": "unpaid",
            "url": "https://checkout.stripe.com/c/pay",
        }

    monkeypatch.setattr(stripe.Stripe, "request", fake_request)
    for _ in range(2):
        response = client.post(f"{invoice_path}/checkout", headers=csrf)
        assert response.json() == {"url": "https://checkout.stripe.com/c/pay"}
    assert requests.count("checkout/sessions") == 1
    assert client.post("/api/client/billing/payment-methods", headers=csrf).json() == {
        "url": "https://billing.stripe.com/p/session",
    }
    assert requests.count("customers") == 1
    webhook_time = auth.utcnow()
    monkeypatch.setattr(auth, "utcnow", lambda: webhook_time)
    now = stripe.epoch(webhook_time)
    body = json.dumps(event).encode()
    assert client.post(WEBHOOK, content=body).status_code == 400
    assert (
        client.post(WEBHOOK, content=body, headers=_signed(body, now - 301)).status_code
        == 400
    )
    assert (
        client.post(WEBHOOK, content=body, headers=_signed(body, now + 301)).status_code
        == 400
    )
    assert (
        client.post(
            WEBHOOK, content=body + b" ", headers=_signed(body, now)
        ).status_code
        == 400
    )
    assert (
        admin.post(WEBHOOK, content=body, headers=_signed(body, now)).status_code == 404
    )
    provider_session["amount_total"] += 1
    mismatch = json.dumps(event).encode()
    assert (
        client.post(
            WEBHOOK, content=mismatch, headers=_signed(mismatch, now)
        ).status_code
        == 400
    )
    for _ in range(2):
        assert (
            client.post(WEBHOOK, content=body, headers=_signed(body, now)).status_code
            == 204
        )
    event["id"] = "evt_secondnotification"
    duplicate_payment = json.dumps(
        event
        | {
            "data": {"object": provider_session | {"amount_total": 1101}},
        }
    ).encode()
    assert (
        client.post(
            WEBHOOK, content=duplicate_payment, headers=_signed(duplicate_payment, now)
        ).status_code
        == 204
    )

    path = db_path(settings.db_url)

    def process():
        billing_worker.process_paid_orders(
            engine, settings, app.state.agent, path, app.state.license
        )

    process()
    with Session(engine) as db:
        assert db.scalars(select(Job)).all() == []
        assert len(db.scalars(select(StripeEvent)).all()) == 2
        assert (
            len(
                db.scalars(
                    select(AuditLog).where(AuditLog.action == "billing.invoice_paid")
                ).all()
            )
            == 1
        )
    if require_approval:
        assert (
            admin.post(f"{ORDERS}/{order['id']}/approve", json=decision).status_code
            == 202
        )
    else:
        proof = row["domain_proof"]
        assert proof["record_name"] == f"_lpanel-order.{order['primary_domain']}"
        monkeypatch.setattr(
            billing_domains,
            "_matches",
            lambda name, value: (
                (name, value) == (proof["record_name"], proof["record_value"])
            ),
        )
        response = client.post(f"{invoice_path}/verify-domain", headers=csrf)
        assert response.status_code == 200 and response.json()["verified"]
        _enable(panel, require_approval=True)
        process()
        with Session(engine) as db:
            assert db.scalars(select(Job)).all() == []
        _enable(panel, require_approval=False)
        if domain_conflict:

            def unavailable(*_args: object) -> str:
                raise sites.SiteConflict("Domain or alias is already in use.")

            with monkeypatch.context() as patch:
                patch.setattr(sites, "check_primary_domain_available", unavailable)
                process()
            with Session(engine) as db:
                assert db.scalars(select(Job)).all() == []
                assert db.scalars(select(Order)).one().status == "pending"
                assert not db.scalars(select(BillingInvoice)).one().auto_approve
                assert (
                    db.scalar(
                        select(AuditLog).where(
                            AuditLog.action == "billing.approval_requires_review"
                        )
                    )
                    is not None
                )
            assert (
                admin.post(f"{ORDERS}/{order['id']}/approve", json=decision).status_code
                == 202
            )
    process()
    with Session(engine) as db:
        job = db.scalars(select(Job)).one()
        username = job.params["username"]
        assert job.kind == orders.PROVISION and job.status == "queued"

    fake_agent.queue_result({**SYSTEM_INFO, "php_default": "8.9"})
    fake_agent.queue_result({"user": username})
    fake_agent.queue_result(
        {"docroot": f"/home/{username}/web/{order['primary_domain']}/public_html"}
    )

    async def provision() -> None:
        async with fake_agent.serve():
            job = jobs.claim_next_job(engine, include_kind=orders.PROVISION)
            assert job is not None
            outcome = await orders.provision(
                app.state.agent, engine, path, settings, app.state.license, job
            )
            jobs.finish_job(engine, job.id, outcome)

    asyncio.run(provision())
    with Session(engine) as db:
        assert db.scalars(select(Order)).one().status == "provisioned"
        invoice = db.scalars(select(BillingInvoice)).one()
        assert invoice.account_id is not None and invoice.paid_at is not None
        schedule = db.get_one(BillingSchedule, invoice.account_id)
        assert schedule.next_due_on == invoice.period_end
    assert (
        admin.get("/api/admin/billing").json()["totals"][0]["revenue_cents"] == "1101"
    )


@pytest.mark.parametrize("lost_response", [False, True])
def test_old_mode_recovery_and_webhook_verification(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, lost_response: bool
) -> None:
    app, _, admin = panel
    client, _, invoice_id = _create_renewal(panel)
    checkout_path = f"/api/client/billing/invoices/{invoice_id}/checkout"
    event = json.loads(FIXTURE.read_bytes())
    obj = event["data"]["object"]

    def fake_request(self, method, path, fields, key=None):
        if method == "GET":
            assert self.read_only and self.test_mode and self.key == "rk_test_old"
            expected = (
                "checkout/sessions"
                if lost_response
                else f"checkout/sessions/{obj['id']}"
            )
            assert path == expected
            expired = obj | {"status": "expired", "payment_status": "unpaid"}
            return {"data": [expired], "has_more": False} if lost_response else expired
        assert self.test_mode
        if path == "customers":
            return {"id": obj["customer"], "livemode": False}
        assert path == "checkout/sessions"
        obj["client_reference_id"] = fields["client_reference_id"]
        obj["metadata"]["lpanel_attempt"] = fields["metadata[lpanel_attempt]"]
        obj["amount_total"] = int(fields["line_items[0][price_data][unit_amount]"])
        if lost_response:
            raise stripe.StripeUnavailable("Connection lost")
        return obj | {
            "status": "open",
            "payment_status": "unpaid",
            "url": "https://checkout.stripe.com/c/pay",
        }

    monkeypatch.setattr(stripe.Stripe, "request", fake_request)
    assert client.post(checkout_path).status_code == (503 if lost_response else 200)
    settings = app.state.settings
    settings.stripe_test_mode = False
    settings.stripe_secret_key = SecretStr("sk_live_current")
    settings.stripe_webhook_secret = SecretStr("whsec_livecurrent")
    settings.stripe_test_reconciliation_key = SecretStr("rk_test_old")
    settings.stripe_test_webhook_secret = SecretStr(SECRET)
    assert client.post(checkout_path).status_code == 409
    assert (
        admin.post(
            f"/api/admin/billing/invoices/{invoice_id}/abandon-checkout"
        ).status_code
        == 409
    )
    event["type"] = "checkout.session.expired"
    obj.update(status="expired", payment_status="unpaid")
    assert _send_event(client, event, "whsec_livecurrent") == 400
    later = auth.utcnow() + timedelta(hours=2)
    monkeypatch.setattr(auth, "utcnow", lambda: later)
    assert billing_worker._recover_checkout(app.state.db, settings, 0) == invoice_id
    assert _send_event(client, event) == 204
    with Session(app.state.db) as db:
        attempt = db.scalars(select(CheckoutAttempt)).one()
        assert attempt.test_mode and attempt.outcome == "expired"
        assert attempt.session_id == obj["id"]
        assert db.scalars(
            select(AuditLog.action)
            .where(AuditLog.details["attempt"].as_string() == attempt.token)
            .order_by(AuditLog.id)
        ).all() == [
            "billing.checkout_reserved",
            "billing.checkout_opened",
            "billing.checkout_expired",
        ]


@pytest.mark.parametrize("outcome", ["expired", "paid", "abandoned"])
def test_invoice_correction_closes_open_checkout(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    app, _, admin = panel
    client, _, invoice_id = _create_renewal(panel)
    checkout_path = f"/api/client/billing/invoices/{invoice_id}/checkout"
    admin_path = f"/api/admin/billing/invoices/{invoice_id}"
    correction = {
        "currency": "USD",
        "subtotal_cents": 2500,
        "previous_currency": "USD",
        "previous_subtotal_cents": 1000,
    }
    event = _mock_checkout(monkeypatch)
    assert client.post(checkout_path).status_code == 200
    response = admin.post(f"{admin_path}/correct", json=correction)
    assert response.status_code == 409 and "correction is pending" in response.text
    assert client.post(checkout_path).status_code == 409
    if outcome == "abandoned":
        settings = app.state.settings
        settings.stripe_test_mode = False
        settings.stripe_secret_key = SecretStr("sk_live_current")
        settings.stripe_webhook_secret = SecretStr("whsec_livecurrent")
        settings.stripe_test_webhook_secret = SecretStr(SECRET)
        (row,) = admin.get("/api/admin/billing/invoices").json()["items"]
        assert row["abandonable"]
        assert admin.post(f"{admin_path}/abandon-checkout").status_code == 204
        with Session(app.state.db) as db:
            abandoned = db.scalar(
                select(AuditLog).where(AuditLog.action == "billing.checkout_refused")
            )
            assert abandoned and "Abandoned" in abandoned.details["reason"]
        assert admin.post(f"{admin_path}/correct", json=correction).status_code == 204
    elif outcome == "expired":
        event["type"] = "checkout.session.expired"
        event["data"]["object"].update(status="expired", payment_status="unpaid")
    assert _send_event(client, event) == 204
    if outcome == "expired":
        assert client.post(checkout_path).status_code == 409
        assert admin.post(f"{admin_path}/correct", json=correction).status_code == 204
    else:
        assert admin.post(f"{admin_path}/correct", json=correction).status_code == 409
    rows = client.get("/api/client/billing").json()["invoices"]["items"]
    assert len(rows) == (1 if outcome == "paid" else 2)
    old = rows[-1]
    assert old["id"] == str(invoice_id)
    assert old["status"] == ("void" if outcome == "expired" else "paid")
    assert old["paid_needs_refund"] == (outcome != "expired")
    assert admin.get("/api/admin/billing").json()["refund_alerts"] == int(
        outcome != "expired"
    )


@pytest.mark.parametrize(
    ("currency", "cents", "stripe_minor"),
    [
        ("USD", 50, 50),
        ("USD", 99_999_999, 99_999_999),
        ("USD", 100_000_000, None),
        ("IDR", 999_999_999_999, 999_999_999_999),
        ("IDR", 1_000_000_000_000, None),
        ("JPY", 5_000, 50),
        ("JPY", 4_999, None),
        ("ISK", 100, 100),
        ("UGX", 101, None),
        ("KWD", 101, 1010),
        ("KWD", 10_000_000, None),
    ],
)
def test_currency_checkout_boundaries(
    currency: str, cents: int, stripe_minor: int | None
) -> None:
    if stripe_minor is None:
        with pytest.raises(stripe.StripeError, match=currency):
            stripe.checkout_amount(cents, currency)
    else:
        assert stripe.checkout_amount(cents, currency) == stripe_minor


def test_invalid_existing_plan_warns_without_advancing_renewal(
    panel: TYPE_PANEL,
) -> None:
    app, _, admin = panel
    _, account_id, _ = _create_renewal(panel)
    with Session(app.state.db) as db, db.begin():
        plan = db.scalars(select(Plan)).one()
        plan.price_cents = 100_000_000
        due = db.get_one(BillingSchedule, account_id).next_due_on
    with Session(app.state.db) as db:
        billing.generate_renewals(
            db, app.state.settings, datetime.combine(due, datetime.min.time())
        )
        assert db.get_one(BillingSchedule, account_id).next_due_on == due
        assert len(db.scalars(select(BillingInvoice)).all()) == 1
    (warning,) = admin.get("/api/admin/billing").json()["plan_warnings"]
    assert "USD" in warning["message"]


def test_conflicting_domain_blocks_checkout_before_any_provider_call(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _, _ = panel
    _enable(panel, require_approval=True)
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(Plan)).one().price_cents = 1000
    client, csrf = _sign_up_client(panel)

    def conflict(*args, **kwargs):
        raise sites.SiteConflict("Domain or alias is already in use.")

    monkeypatch.setattr(sites, "check_primary_domain_available", conflict)
    provider = MagicMock(side_effect=AssertionError("Stripe must not be called"))
    monkeypatch.setattr(stripe.Stripe, "request", provider)
    (row,) = client.get("/api/client/billing").json()["invoices"]["items"]
    assert not row["payable"]
    result = client.post(
        f"/api/client/billing/invoices/{row['id']}/checkout", headers=csrf
    )
    assert result.status_code == 409 and "already in use" in result.text
    provider.assert_not_called()
    with Session(app.state.db) as db:
        assert db.scalars(select(CheckoutAttempt)).all() == []


def test_long_domain_notice_and_unicode_invoice_html(
    panel: TYPE_PANEL,
) -> None:
    app, _, _ = panel
    _enable(panel, require_approval=False)
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(Plan)).one().price_cents = 1000
    client, _ = _sign_up_client(panel)
    with Session(app.state.db) as db, db.begin():
        db.scalars(select(Order)).one().primary_domain = ".".join(
            ["a" * 63, "b" * 63, "c" * 63, "d" * 58]
        )
        invoice = db.scalars(select(BillingInvoice)).one()
        invoice.customer_name = "山田"
        invoice.issuer_name = "Хостинг"
    (row,) = client.get("/api/client/billing").json()["invoices"]["items"]
    assert (
        row["payable"] and row["manual_domain_review"] and row["domain_proof"] is None
    )
    assert not row["pdf_available"]
    response = client.get(f"/api/client/billing/invoices/{row['id']}/pdf")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-disposition"].endswith('.html"')
    assert "山田" in response.text and "Хостинг" in response.text


def test_correction_during_customer_creation_prevents_checkout_dispatch(
    panel: TYPE_PANEL, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, _, admin = panel
    client, _, invoice_id = _create_renewal(panel)
    correction_path = f"/api/admin/billing/invoices/{invoice_id}/correct"
    correction = {
        "currency": "USD",
        "subtotal_cents": 2000,
        "previous_currency": "USD",
        "previous_subtotal_cents": 1000,
    }

    def create_customer(self, request_id):
        response = admin.post(correction_path, json=correction)
        assert response.status_code == 409 and "correction is pending" in response.text
        return "cus_billingcustomer"

    monkeypatch.setattr(stripe.Stripe, "customer", create_customer)
    provider = MagicMock(
        side_effect=AssertionError("Checkout was closed before dispatch")
    )
    monkeypatch.setattr(stripe.Stripe, "checkout", provider)
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/checkout").status_code
        == 409
    )
    provider.assert_not_called()
    with Session(app.state.db) as db:
        attempt = db.scalars(select(CheckoutAttempt)).one()
        assert attempt.outcome == "refused" and attempt.session_id is None
        assert db.scalar(
            select(AuditLog.id).where(AuditLog.action == "billing.checkout_refused")
        )
    assert admin.post(correction_path, json=correction).status_code == 204
