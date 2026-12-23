import json
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, timedelta
from pathlib import Path
from threading import Event
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.types import Receive, Scope, Send
from test_billing import _client_session, _create_renewal
from test_orders import ADMIN, ADMIN_HEADERS, PANEL, TYPE_PANEL, panel

from lpanel.middleware import PanelIngress
from lpanel.models import (
    AuditLog,
    BillingEntry,
    BillingInvoice,
    CheckoutAttempt,
    MayaSettings,
)
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import auth, billing_ledger, billing_maya, maya, maya_settings

__all__ = ["panel"]

PUBLIC = "pk-not-a-real-public-key"
SECRET = "sk-not-a-real-secret-key"
SETTINGS = "/api/admin/billing/maya/settings"
REGISTER = "/api/admin/billing/maya/register-webhooks"
SANDBOX_IP = "13.229.160.234"
CHECKOUT = str(uuid4())
REDIRECT = f"https://payments-web-sandbox.paymaya.com/v2/checkout?id={CHECKOUT}"
NONCE = "test-webhook-nonce"


class Response:
    def __init__(self, status, payload):
        self.status = status
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def read(self, size):
        return json.dumps(self.payload).encode()[:size]


class FakeMaya:
    def __init__(self):
        self.calls = []
        self.hooks = []
        self.reference = ""
        self.payment = None
        self.lost_checkout = False
        self.wrong_key = None
        self.before_lookup = lambda: None

    def connect(self, host, *, timeout):
        assert host in {"pg-sandbox.paymaya.com", "pg.paymaya.com"}
        assert timeout == 2
        return FakeConnection(self, host)

    def reply(self, method, path, body, key):
        if key == self.wrong_key:
            return Response(401, {"error": "test auth rejection"})
        if method == "GET" and path.endswith("/status"):
            assert key.startswith("pk-")
            return Response(404, {})
        if path.startswith(maya.WEBHOOKS):
            assert key.startswith("sk-")
            if method == "GET":
                return Response(200, self.hooks)
            if method == "POST":
                self.hooks.append({"id": str(uuid4()), **body})
                return Response(201, self.hooks[-1])
            assert method == "PUT"
            webhook = next(hook for hook in self.hooks if path.endswith(hook["id"]))
            webhook.update(body)
            return Response(200, webhook)
        if path == "/checkout/v1/checkouts":
            assert method == "POST"
            assert key == PUBLIC
            self.reference = body["requestReferenceNumber"]
            if self.lost_checkout:
                raise TimeoutError
            return Response(200, {"checkoutId": CHECKOUT, "redirectUrl": REDIRECT})
        assert method == "GET"
        assert key == SECRET
        if path == f"{maya.PAYMENTS}/{CHECKOUT}":
            self.before_lookup()
            return Response(200, self.payment) if self.payment else Response(404, {})
        assert path == f"/payments/v1/payment-rrns/{self.reference}"
        return Response(200, [self.payment] if self.payment else [])


class FakeConnection:
    def __init__(self, gateway, host):
        self.gateway = gateway
        self.host = host

    def request(self, method, path, raw, headers):
        scheme, encoded = headers["Authorization"].split(" ")
        assert scheme == "Basic"
        key, password = b64decode(encoded).decode().split(":")
        assert not password
        body = json.loads(raw) if raw else None
        self.gateway.calls.append((self.host, method, path, body, key))
        self.response = self.gateway.reply(method, path, body, key)

    def getresponse(self):
        return self.response

    def close(self):
        pass


@pytest.fixture
def gateway(monkeypatch):
    fake = FakeMaya()
    monkeypatch.setattr(maya, "HTTPSConnection", fake.connect)
    return fake


@pytest.fixture
def signing_key(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # Exercise rollover using the second key of the sandbox pair.
    monkeypatch.setitem(maya.WEBHOOK_KEYS, True, (maya.WEBHOOK_KEYS[True][0], pem))
    monkeypatch.setattr(billing_maya, "_rejections", {})
    return key


def _configure(admin, *, mode="sandbox"):
    return admin.put(
        SETTINGS,
        json={
            "enabled": True,
            "mode": mode,
            "public_key": PUBLIC,
            "secret_key": SECRET,
        },
    )


def _renewal(panel, *, currency="PHP"):
    client, account_id, invoice_id = _create_renewal(panel)
    app, _, admin = panel
    with Session(app.state.db) as db, db.begin():
        db.get_one(BillingInvoice, invoice_id).currency = currency
    result = _configure(admin)
    assert result.status_code == 200, result.text
    return client, account_id, invoice_id


def _receipt(gateway, status=maya.SUCCESS):
    return {
        "id": CHECKOUT,
        "requestReferenceNumber": gateway.reference,
        "amount": 11.0,
        "currency": "PHP",
        "isPaid": status == maya.SUCCESS,
        "status": status,
        "fundSource": {
            "type": "qrph",
            "details": {"first6": "000000"},
            "tags": ["test", None, ""],
        },
        "receiptNumber": "sandbox-receipt",
        "metadata": {"null": None, "empty": []},
    }


def _signed(receipt, private_key, *, age=0):
    raw = json.dumps(receipt, separators=(",", ":")).encode()
    paid = "true" if receipt["isPaid"] else "false"
    reference = receipt.get("requestReferenceNumber")
    reference_pair = f"&requestReferenceNumber={reference}" if reference else ""
    canonical = (
        "amount=11&currency=PHP&fundSource.details.first6=000000&fundSource.tags.0=test"
        f"&fundSource.type=qrph&id={CHECKOUT}&isPaid={paid}&receiptNumber=sandbox-receipt"
        f"{reference_pair}&status={receipt['status']}&nonce={NONCE}"
    )
    signature = private_key.sign(
        canonical.encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    return raw, {
        "Content-Type": "application/json",
        "X-Maya-Webhook-Signature": f"nonce={NONCE},v1={signature.hex()}",
        "X-Maya-Webhook-Timestamp": str(
            int(
                (auth.utcnow().replace(tzinfo=UTC) - timedelta(seconds=age)).timestamp()
                * 1000
            )
        ),
    }


def _webhook(app, source=SANDBOX_IP):
    return TestClient(app, base_url=PANEL, client=(source, 41000))


def _invoice(client):
    return client.get("/api/client/billing").json()["invoices"]["items"][0]


def _attempt(app):
    with Session(app.state.db) as db:
        return db.scalars(select(CheckoutAttempt)).one()


def test_published_maya_keys_parse():
    keys = [
        maya.verification_key(pem)
        for mode in (True, False)
        for pem in maya.WEBHOOK_KEYS[mode]
    ]
    assert len({key.public_numbers().n for key in keys}) == 4
    assert all(key.key_size >= 2048 for key in keys)


def test_settings_registration_keys_and_access(panel: TYPE_PANEL, gateway):
    app, _, admin = panel
    client = TestClient(app, base_url=PANEL, headers=ADMIN_HEADERS)
    unsigned = TestClient(app, base_url=ADMIN)
    email = "maya-client@example.test"
    with Session(app.state.db) as db, db.begin():
        _client_session(db, email=email)
    client_on_admin = TestClient(
        app,
        base_url=ADMIN,
        headers={
            "Cookie": f"{SESSION_COOKIE}={email}; {CSRF_COOKIE}=billing",
            CSRF_HEADER: "billing",
        },
    )
    for method, path, body in (
        ("PUT", SETTINGS, {"enabled": True, "mode": "sandbox"}),
        ("POST", REGISTER, None),
    ):
        assert client.request(method, path, json=body).status_code == 403
        assert unsigned.request(method, path, json=body).status_code == 401
        assert client_on_admin.request(method, path, json=body).status_code in (
            401,
            403,
        )
        assert (
            admin.request(
                method, path, json=body, headers={CSRF_HEADER: "wrong"}
            ).status_code
            == 403
        )
    assert gateway.calls == []
    for key in (SECRET, PUBLIC):
        gateway.wrong_key = key
        denied = _configure(admin)
        assert denied.status_code == 422
        assert "selected environment" in denied.text and key not in denied.text
    gateway.wrong_key = None
    saved = _configure(admin)
    assert saved.status_code == 200, saved.text
    assert saved.json()["secret_key_last4"] == SECRET[-4:]
    for output in (saved.text, admin.get("/api/admin/billing").text):
        assert SECRET not in output and PUBLIC not in output
    with Session(app.state.db) as db:
        row = db.get_one(MayaSettings, True)
        assert row.secret_key_ciphertext and SECRET not in row.secret_key_ciphertext
        assert maya_settings.gateway(app.state.settings, row).secret == SECRET
    gateway.calls.clear()
    gateway.hooks = [
        {
            "name": maya.SUCCESS,
            "id": str(uuid4()),
            "callbackUrl": "https://old.example.test/",
        }
    ]
    assert admin.post(REGISTER).status_code == 204
    assert [call[1] for call in gateway.calls] == ["GET", "PUT", "POST", "POST", "POST"]
    assert all(
        hook["callbackUrl"] == PANEL + maya.WEBHOOK_PATH for hook in gateway.hooks
    )
    assert {hook["name"] for hook in gateway.hooks} == set(maya.EVENTS)
    assert admin.post(REGISTER).status_code == 204
    assert [call[1] for call in gateway.calls[5:]] == ["GET"]
    billing = admin.put(
        "/api/admin/billing/settings",
        json={
            "enabled": True,
            "tax_basis_points": 1000,
            "require_approval": True,
        },
    )
    assert billing.status_code == 200, billing.text
    with Session(app.state.db) as db:
        logs = db.scalars(
            select(AuditLog).where(AuditLog.action.like("billing.maya%"))
        ).all()
        assert (
            sum(row.action == "billing.maya_webhooks_registered" for row in logs) == 2
        )
        assert all(SECRET not in json.dumps(row.details) for row in logs)


def test_checkout_php_and_authoritative_webhook(
    panel: TYPE_PANEL, gateway, signing_key
):
    app, _, admin = panel
    client, _, invoice_id = _renewal(panel)
    checkout = f"/api/client/billing/invoices/{invoice_id}"
    assert _invoice(client)["can_pay_maya"]
    assert (
        client.post(f"{checkout}/maya", headers={CSRF_HEADER: "wrong"}).status_code
        == 403
    )
    assert client.post(f"{checkout}/maya").json() == {"url": REDIRECT}
    assert client.post(f"{checkout}/maya").json() == {"url": REDIRECT}
    (call,) = [item for item in gateway.calls if item[2] == "/checkout/v1/checkouts"]
    assert call[3]["totalAmount"] == {
        "value": "11.00",
        "currency": "PHP",
        "details": {"subtotal": "10.00", "tax": "1.00"},
    }
    assert call[3]["buyer"]["contact"]["email"] == "renewal@example.test"
    assert set(call[3]["redirectUrl"].values()) == {
        f"{PANEL}/billing?invoice={invoice_id}&payment=maya-return"
    }
    assert _attempt(app).session_id == CHECKOUT
    assert client.get(
        f"/billing?invoice={invoice_id}&payment=maya-return"
    ).status_code in (200, 404)
    assert _invoice(client)["status"] == "unpaid"
    assert client.post(f"{checkout}/checkout").status_code == 409
    assert (
        admin.post(
            f"/api/admin/billing/invoices/{invoice_id}/bank-payment",
            json={
                "reference": "BANK-TEST",
                "amount_cents": "1100",
                "currency": "PHP",
            },
        ).status_code
        == 409
    )
    receipt = _receipt(gateway)
    gateway.payment = receipt
    hint = {
        key: value for key, value in receipt.items() if key != "requestReferenceNumber"
    }
    raw, headers = _signed(hint, signing_key)
    socket = Path("/run/lpanel-test/proxy.sock")
    ingress = PanelIngress(app, socket, app.state.db)

    async def through_proxy(scope: Scope, receive: Receive, send: Send) -> None:
        await ingress(
            {**scope, "server": (str(socket), None), "client": None},
            receive,
            send,
        )

    webhook = TestClient(through_proxy, base_url=PANEL)
    assert (
        webhook.post(
            maya.WEBHOOK_PATH,
            content=raw,
            headers=headers
            | {"X-Real-IP": "192.0.2.55", "X-Forwarded-For": SANDBOX_IP},
        ).status_code
        == 403
    )
    headers |= {"X-Real-IP": SANDBOX_IP, "X-Forwarded-For": "192.0.2.55"}
    assert (
        webhook.post(maya.WEBHOOK_PATH, content=raw, headers=headers).status_code == 204
    )
    assert (
        webhook.post(maya.WEBHOOK_PATH, content=raw, headers=headers).status_code == 204
    )
    assert sum(call[2] == f"{maya.PAYMENTS}/{CHECKOUT}" for call in gateway.calls) == 1
    assert _invoice(client)["status"] == "paid"
    with Session(app.state.db) as db:
        payment = db.scalars(select(BillingEntry)).one()
        assert (
            payment.method,
            payment.reference,
            payment.amount_cents,
            payment.needs_review,
        ) == ("maya", CHECKOUT, 1100, False)


def test_checkout_rejects_non_php(panel: TYPE_PANEL, gateway):
    client, _, invoice_id = _renewal(panel, currency="USD")
    assert not _invoice(client)["can_pay_maya"]
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/maya").status_code
        == 409
    )
    assert all(call[1] == "GET" for call in gateway.calls)


def test_webhook_rejects_bad_signature_timestamp_json_and_ip(
    panel: TYPE_PANEL, gateway, signing_key
):
    app, _, _ = panel
    client, _, invoice_id = _renewal(panel)
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/maya").status_code
        == 200
    )
    receipt = _receipt(gateway)
    raw, headers = _signed(receipt, signing_key)
    webhook = _webhook(app)
    wrong_nonce = headers | {
        "X-Maya-Webhook-Signature": headers["X-Maya-Webhook-Signature"].replace(
            NONCE, "another-nonce"
        )
    }
    bad = [
        (raw.replace(b"sandbox-receipt", b"tampered"), headers, 400),
        (raw, wrong_nonce, 400),
        (*_signed(receipt, signing_key, age=301), 400),
        (raw.replace(b'"isPaid":true', b'"isPaid":false,"isPaid":true'), headers, 400),
        (b" " * (maya.MAX_WEBHOOK_BYTES + 1), headers, 413),
    ]
    gateway.calls.clear()
    for body, request_headers, status in bad:
        assert (
            webhook.post(
                maya.WEBHOOK_PATH, content=body, headers=request_headers
            ).status_code
            == status
        )
    spoofed = headers | {
        "X-Forwarded-For": SANDBOX_IP,
        "X-Real-IP": SANDBOX_IP,
        "CF-Connecting-IP": SANDBOX_IP,
    }
    for _ in range(2):
        assert (
            _webhook(app, "192.0.2.55")
            .post(maya.WEBHOOK_PATH, content=raw, headers=spoofed)
            .status_code
            == 403
        )
    assert (
        _webhook(app, "18.138.50.235")
        .post(maya.WEBHOOK_PATH, content=raw, headers=headers)
        .status_code
        == 400
    )
    assert gateway.calls == []
    assert _invoice(client)["status"] == "unpaid"
    with Session(app.state.db) as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action == "billing.maya_webhook_rejected")
        ).all()
        assert {row.details["reason"] for row in rows} == {
            "signature",
            "timestamp",
            "json",
            "body_size",
            "source_ip",
        }
        assert sum(row.details["reason"] == "source_ip" for row in rows) == 1
        assert all("sandbox-receipt" not in json.dumps(row.details) for row in rows)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("amount", 11.0000000001),
        ("currency", "USD"),
        ("requestReferenceNumber", "bad"),
        ("isPaid", False),
        ("id", "ffffffff-ffff-ffff-ffff-ffffffffffff"),
    ],
)
def test_lookup_must_match_invoice(
    panel: TYPE_PANEL, gateway, signing_key, field, value
):
    app, _, _ = panel
    client, _, invoice_id = _renewal(panel)
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/maya").status_code
        == 200
    )
    receipt = _receipt(gateway)
    gateway.payment = receipt | {field: value}
    raw, headers = _signed(receipt, signing_key)
    assert (
        _webhook(app).post(maya.WEBHOOK_PATH, content=raw, headers=headers).status_code
        == 400
    )
    assert _invoice(client)["status"] == "unpaid" and _attempt(app).outcome is None


@pytest.mark.parametrize("status", maya.UNPAID)
def test_failure_closes_attempt_and_late_charge_can_be_refunded(
    panel: TYPE_PANEL, gateway, signing_key, status
):
    app, _, admin = panel
    client, _, invoice_id = _renewal(panel)
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/maya").status_code
        == 200
    )
    gateway.payment = _receipt(gateway, status)
    raw, headers = _signed(gateway.payment, signing_key)
    webhook = _webhook(app)
    assert (
        webhook.post(maya.WEBHOOK_PATH, content=raw, headers=headers).status_code == 204
    )
    assert _attempt(app).outcome == (
        "expired" if status == "PAYMENT_EXPIRED" else "refused"
    )
    with Session(app.state.db) as db, db.begin():
        db.get_one(BillingInvoice, invoice_id).voided_at = auth.utcnow()
    gateway.payment = _receipt(gateway)
    raw, headers = _signed(gateway.payment, signing_key)
    assert (
        webhook.post(maya.WEBHOOK_PATH, content=raw, headers=headers).status_code == 204
    )
    assert (
        webhook.post(maya.WEBHOOK_PATH, content=raw, headers=headers).status_code == 204
    )
    assert _invoice(client)["paid_needs_refund"]
    admin_invoice = admin.get("/api/admin/billing/invoices").json()["items"][0]
    assert admin_invoice["maya_manager_url"] == maya.MANAGER_URLS[True]
    assert _attempt(app).late_paid_at is not None
    path = f"/api/admin/billing/invoices/{invoice_id}/adjustments"
    data = {
        "kind": "refund",
        "reference": "maya-refund-1",
        "currency": "PHP",
        "amount_cents": "1000",
        "note": "Sandbox refund",
        "payment_reference": CHECKOUT,
    }
    assert admin.post(path, json=data).status_code == 204
    assert admin.post(path, json=data).status_code == 204
    assert (
        admin.post(
            path, json=data | {"reference": "maya-refund-2", "amount_cents": "101"}
        ).status_code
        == 409
    )
    assert (
        admin.post(
            path, json=data | {"reference": "maya-refund-2", "amount_cents": "100"}
        ).status_code
        == 204
    )
    with Session(app.state.db) as db:
        invoice = db.get_one(BillingInvoice, invoice_id)
        assert invoice.paid_needs_refund and not invoice.auto_approve
        payment = billing_ledger.find(db, "maya", "payment", CHECKOUT, True)
        assert payment is not None and payment.resolved_at is not None
        assert len(db.scalars(select(BillingEntry)).all()) == 3


@pytest.mark.parametrize(
    ("lost", "found"), [(False, True), (True, True), (True, False)]
)
def test_reconciliation_without_webhook(panel: TYPE_PANEL, gateway, lost, found):
    app, _, admin = panel
    client, _, invoice_id = _renewal(panel)
    gateway.lost_checkout = lost
    checkout = f"/api/client/billing/invoices/{invoice_id}/maya"
    assert client.post(checkout).status_code == (503 if lost else 200)
    if lost:
        assert client.post(checkout).status_code == 409
    assert billing_maya.recover(app.state.db, app.state.settings, 0) == 0
    # Switching modes leaves the previous sandbox merchant available for recovery.
    assert _configure(admin, mode="live").status_code == 200
    with Session(app.state.db) as db, db.begin():
        attempt = db.scalars(select(CheckoutAttempt)).one()
        attempt.started_at -= timedelta(minutes=66 if not found else 4)
    gateway.payment = _receipt(gateway) if found else None
    gateway.calls.clear()
    assert billing_maya.recover(app.state.db, app.state.settings, 0) == invoice_id
    assert [call[2] for call in gateway.calls] == [
        f"/payments/v1/payment-rrns/{gateway.reference}"
        if lost
        else f"{maya.PAYMENTS}/{CHECKOUT}"
    ]
    assert gateway.calls[0][0] == "pg-sandbox.paymaya.com"
    assert _attempt(app).outcome == ("paid" if found else "refused")
    assert _invoice(client)["status"] == ("paid" if found else "unpaid")


def test_verification_serialized_for_one_attempt(
    panel: TYPE_PANEL, gateway, signing_key
):
    app, _, _ = panel
    client, _, invoice_id = _renewal(panel)
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/maya").status_code
        == 200
    )
    gateway.payment = _receipt(gateway)
    raw, headers = _signed(gateway.payment, signing_key)
    called = Event()
    release = Event()

    def block():
        called.set()
        assert release.wait(3)

    gateway.before_lookup = block

    def deliver():
        return (
            _webhook(app)
            .post(maya.WEBHOOK_PATH, content=raw, headers=headers)
            .status_code
        )

    with ThreadPoolExecutor(max_workers=1) as executor:
        first = executor.submit(deliver)
        try:
            assert called.wait(3)
            assert deliver() == 503
        finally:
            release.set()
        assert first.result() == 204
    assert deliver() == 204
    assert sum(call[2] == f"{maya.PAYMENTS}/{CHECKOUT}" for call in gateway.calls) == 1


def test_maya_migration_preserves_legacy_attempts_and_ledger(
    panel: TYPE_PANEL, gateway
):
    from alembic import command
    from sqlalchemy import inspect

    from lpanel import db as database

    app, _, _ = panel
    client, _, invoice_id = _renewal(panel)
    assert (
        client.post(f"/api/client/billing/invoices/{invoice_id}/maya").status_code
        == 200
    )
    with Session(app.state.db) as db, db.begin():
        invoice = db.get_one(BillingInvoice, invoice_id)
        db.add(
            CheckoutAttempt(
                token="legacy-stripe",
                invoice_id=invoice_id,
                test_mode=True,
                started_at=auth.utcnow(),
                session_id="cs_test_paid",
                outcome="paid",
            )
        )
        billing_ledger.add(
            db,
            invoice,
            "payment",
            "maya",
            billing_ledger.BankPayment(
                reference=CHECKOUT,
                amount_cents="1100",
                currency="PHP",
            ),
        )
    config = database.migration_config()
    with database.migration_transaction(app.state.db) as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0089")
        schema = inspect(connection)
        assert not schema.has_table("maya_settings")
        assert "provider" not in {
            column["name"] for column in schema.get_columns("checkout_attempts")
        }
        assert connection.exec_driver_sql(
            "SELECT token FROM checkout_attempts"
        ).scalars().all() == ["legacy-stripe"]
        assert (
            connection.exec_driver_sql(
                "SELECT reference FROM billing_entries"
            ).scalar_one()
            == CHECKOUT
        )
        command.upgrade(config, "0090")
        assert (
            connection.exec_driver_sql(
                "SELECT provider FROM checkout_attempts"
            ).scalar_one()
            == "stripe"
        )
